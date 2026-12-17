require('dotenv').config();
// ==========================================
// PEÇAS DO MOTOR E CONFIGURAÇÕES
// ==========================================
const express = require('express');
const cors = require('cors');
const http = require('http'); // <-- NOVO
const { Server } = require('socket.io'); // <-- NOVO
const { Pool } = require('pg');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const sharp = require('sharp'); 
const crypto = require('crypto');

// --- INÍCIO DA BLINDAGEM DE SEGURANÇA ---
const jwt = require('jsonwebtoken'); 
const SEGREDO_JWT = process.env.JWT_SECRET;
if (!SEGREDO_JWT) {
    console.error('❌ ERRO CRÍTICO: Variável JWT_SECRET não configurada no Easypanel!');
    process.exit(1);
}

function verificarToken(req, res, next) {
    const token = req.headers['authorization'];
    if (!token) return res.status(403).json({ erro: "Acesso negado. Onde está o seu crachá?" });
    
    try {
        const tokenLimpo = token.split(' ')[1] || token;
        const decodificado = jwt.verify(tokenLimpo, SEGREDO_JWT);
        // 🛡️ Impede que um crachá de cliente do Clube Icesoft acesse telas internas da loja
        if (decodificado.tipo === 'cliente' || !decodificado.id) {
            return res.status(403).json({ erro: "Acesso restrito à equipe da loja." });
        }
        req.usuario = decodificado;
        next(); 
    } catch (e) {
        res.status(401).json({ erro: "Crachá falso ou vencido!" });
    }
}

// 🔒 Deixa o Cardápio Digital ler (GET), mas exige crachá para criar, editar ou apagar
function protegerEscrita(req, res, next) {
    if (req.method === 'GET' || req.method === 'OPTIONS') return next();
    return verificarToken(req, res, next);
}

// 🔐 Criptografia nativa de senhas (scrypt)
function gerarHashSenha(senhaPura) {
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.scryptSync(String(senhaPura), salt, 64).toString('hex');
    return `scrypt:${salt}:${hash}`;
}

function verificarSenhaHash(senhaDigitada, senhaSalva) {
    if (!senhaSalva || !String(senhaSalva).startsWith('scrypt:')) return false;
    const partes = String(senhaSalva).split(':');
    if (partes.length !== 3) return false;
    const [, salt, hashOriginal] = partes;
    const hashCalculado = crypto.scryptSync(String(senhaDigitada), salt, 64);
    const bufferOriginal = Buffer.from(hashOriginal, 'hex');
    if (hashCalculado.length !== bufferOriginal.length) return false;
    return crypto.timingSafeEqual(hashCalculado, bufferOriginal);
}

// 🛡️ Limitador de tentativas por IP (bloqueia robôs de força bruta e spam)
function criarLimitador(maxTentativas, janelaMs, mensagemErro) {
    const registros = new Map();
    return (req, res, next) => {
        const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.ip || 'desconhecido';
        const agora = Date.now();
        const atual = registros.get(ip);

        if (!atual || agora > atual.expira) {
            if (registros.size > 5000) registros.clear();
            registros.set(ip, { contagem: 1, expira: agora + janelaMs });
            return next();
        }
        if (atual.contagem >= maxTentativas) {
            return res.status(429).json({ erro: mensagemErro });
        }
        atual.contagem++;
        next();
    };
}

const limitadorLogin = criarLimitador(10, 15 * 60 * 1000, "Muitas tentativas de login. Aguarde 15 minutos e tente novamente.");
const limitadorCodigo2FA = criarLimitador(5, 10 * 60 * 1000, "Muitas solicitações de código. Aguarde alguns minutos.");
const limitadorLoginCliente = criarLimitador(10, 10 * 60 * 1000, "Muitas tentativas. Aguarde alguns minutos e tente novamente.");

// 🛡️ Confere se quem está pedindo os dados do cliente é o próprio titular (logado via 2FA) ou o admin
function verificarTokenCliente(req, telAlvoLimpo) {
    const auth = req.headers['authorization'];
    if (!auth || !telAlvoLimpo) return false;
    try {
        const tokenLimpo = auth.split(' ')[1] || auth;
        const dec = jwt.verify(tokenLimpo, SEGREDO_JWT);
        if (dec.cargo === 'admin') return true;
        return dec.tipo === 'cliente' && dec.telefone === telAlvoLimpo;
    } catch (e) {
        return false;
    }
}
// --- FIM DA BLINDAGEM DE SEGURANÇA ---

const app = express();
app.disable('x-powered-by');

// 🛡️ Cabeçalhos básicos de proteção HTTP
app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
});

// 🔒 Lista oficial de domínios autorizados (Cardápio, Painel, Subdomínios e App Electron)
function validarOrigemPermitida(origin, callback) {
    // Permite webhooks (Mercado Pago / Evolution) e o mini app Electron (sem Origin ou file://)
    if (!origin || origin === 'null' || origin.startsWith('file://')) {
        return callback(null, true);
    }
    try {
        const host = new URL(origin).hostname.toLowerCase();
        const permitido =
            host === 'icesoftsorvetes.com.br' || host.endsWith('.icesoftsorvetes.com.br') ||
            host === 'convertmenu.com.br' || host.endsWith('.convertmenu.com.br') ||
            host === 'localhost' || host === '127.0.0.1';
        if (permitido) return callback(null, true);
    } catch (e) {}
    return callback(new Error('Origem bloqueada pela política de segurança da Icesoft.'));
}

// 1. Cria o servidor HTTP do Node encapsulando o Express
const server = http.createServer(app);

// 2. Acopla o Socket.IO ao servidor HTTP
const io = new Server(server, {
    cors: {
        origin: validarOrigemPermitida,
        methods: ['GET', 'POST']
    }
});

// 3. Monitora quem se conecta no 'Rádio'
let clientesNoCardapio = 0; // 📡 Memória do Radar

io.on('connection', (socket) => {
    console.log(`🔌 Novo dispositivo conectado: ${socket.id}`);

    // Quando um cliente abre o Cardápio Digital
    socket.on('entrou_no_cardapio', () => {
        socket.isClienteCardapio = true; // Coloca um "crachá" invisível neste celular
        clientesNoCardapio++;
        io.emit('atualiza_clientes_online', clientesNoCardapio); // Grita no rádio para o PDV ouvir
    });

    // Quando o cliente fecha a aba ou o navegador
    socket.on('disconnect', () => {
         console.log(`❌ Dispositivo desconectado: ${socket.id}`);
         if (socket.isClienteCardapio) {
             clientesNoCardapio--;
             if (clientesNoCardapio < 0) clientesNoCardapio = 0;
             io.emit('atualiza_clientes_online', clientesNoCardapio); // Atualiza o PDV
         }
    });
});

app.use(cors({
    origin: validarOrigemPermitida,
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(express.json({ limit: '15mb' }));
app.use(express.urlencoded({ limit: '15mb', extended: true }));

// 🔒 TRANCAS GERAIS DA OPERAÇÃO INTERNA DA LOJA
app.use('/api/relatorios', verificarToken);
app.use('/api/caixa', verificarToken);
app.use('/api/mesas', verificarToken);
app.use('/api/insumos', verificarToken);
app.use('/api/imprimir', verificarToken);

// 🔒 Cardápio pode ler (GET), mas só quem está logado altera/cria/apaga
app.use('/api/produtos', protegerEscrita);
app.use('/api/grupos', protegerEscrita);
app.use('/api/categorias', protegerEscrita);
app.use('/api/cidades', protegerEscrita);
app.use('/api/bairros', protegerEscrita);
app.use('/api/loja/status', protegerEscrita);
app.use('/api/vendas', (req, res, next) => {
    if (req.method === 'PUT' || req.method === 'DELETE') return verificarToken(req, res, next);
    return next();
});

// 🩺 ROTA DE SAÚDE (HEALTH CHECK) PARA O EASYPANEL NÃO MATAR O SERVIDOR
app.get('/', (req, res) => {
    res.status(200).send('API da Icesoft operando 100% e Saudável!');
});

const pastaUploads = path.join(__dirname, 'uploads');

// 🚀 PERFORMANCE 2026: Entrega AVIF automaticamente para celulares compatíveis + Cache de 1 ano
app.use('/uploads', (req, res, next) => {
    res.setHeader('Vary', 'Accept');
    if (req.method === 'GET' && req.path.endsWith('.webp') && (req.headers.accept || '').includes('image/avif')) {
        const nomeSeguro = path.basename(req.path).replace(/\.webp$/i, '.avif');
        const caminhoAvif = path.join(pastaUploads, nomeSeguro);
        if (fs.existsSync(caminhoAvif)) {
            res.setHeader('Content-Type', 'image/avif');
            res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
            return res.sendFile(caminhoAvif);
        }
    }
    next();
}, express.static(pastaUploads, {
    maxAge: '365d',
    immutable: true
}));

const storage = multer.memoryStorage(); 
const upload = multer({
    storage: storage,
    limits: { fileSize: 10 * 1024 * 1024 }, // Máximo de 10MB por foto
    fileFilter: (req, file, cb) => {
        if (file.mimetype && file.mimetype.startsWith('image/')) {
            cb(null, true);
        } else {
            cb(new Error('Apenas arquivos de imagem são permitidos.'));
        }
    }
});

app.post('/api/upload', verificarToken, (req, res, next) => {
    upload.single('imagem')(req, res, (err) => {
        if (err) return res.status(400).json({ sucesso: false, erro: err.message || "Arquivo inválido." });
        next();
    });
}, async (req, res) => {
    try {
        if (!req.file) return res.status(400).json({ sucesso: false, erro: "Nenhuma imagem foi enviada." });

        const baseNome = Date.now() + '-' + Math.round(Math.random() * 1E9);
        const nomeWebp = `${baseNome}.webp`;
        const caminhoWebp = path.join(pastaUploads, nomeWebp);
        const caminhoAvif = path.join(pastaUploads, `${baseNome}.avif`);

        if (!fs.existsSync(pastaUploads)){ fs.mkdirSync(pastaUploads, { recursive: true }); }

        const imgBase = sharp(req.file.buffer)
            .rotate()
            .resize({ width: 800, height: 800, fit: 'inside', withoutEnlargement: true });

        // Gera WebP (compatibilidade universal) + AVIF (ultra leve) em paralelo
        await Promise.all([
            imgBase.clone().webp({ quality: 78 }).toFile(caminhoWebp),
            imgBase.clone().avif({ quality: 62, effort: 4 }).toFile(caminhoAvif).catch(() => null)
        ]);

        res.json({ sucesso: true, url: `/uploads/${nomeWebp}` });
    } catch (erro) { 
        res.status(500).json({ sucesso: false, erro: "Erro ao comprimir e salvar a imagem." }); 
    }
});

// ==========================================
// CONEXÃO COM O BANCO DE DADOS NA NUVEM (NEON)
// ==========================================
const pool = new Pool({
    connectionString: process.env.DATABASE_URL
});

pool.connect()
    .then(() => {
        console.log('☁️ Banco de Dados PostgreSQL Conectado!');
        return pool.query(`
            CREATE TABLE IF NOT EXISTS vendas (
                id SERIAL PRIMARY KEY, produto_nome VARCHAR(255) DEFAULT 'Pedido Diversos',
                valor_total DECIMAL(10,2), forma_pagamento VARCHAR(50), itens JSONB DEFAULT '[]',
                data_hora TIMESTAMP DEFAULT CURRENT_TIMESTAMP, status VARCHAR(50) DEFAULT 'Concluída',
                cliente_nome VARCHAR(100), cliente_telefone VARCHAR(20), cliente_endereco TEXT,
                origem VARCHAR(50) DEFAULT 'Balcão', observacoes TEXT, transacao_id VARCHAR(100),
                numero_diario INTEGER DEFAULT 0, data_diaria DATE DEFAULT CURRENT_DATE
            );
            CREATE TABLE IF NOT EXISTS configuracoes (chave VARCHAR(50) PRIMARY KEY, valor TEXT NOT NULL);
            INSERT INTO configuracoes (chave, valor) VALUES ('status_delivery', 'aberto') ON CONFLICT (chave) DO NOTHING;
            CREATE TABLE IF NOT EXISTS cidades (id SERIAL PRIMARY KEY, nome VARCHAR(100) UNIQUE NOT NULL);
            CREATE TABLE IF NOT EXISTS bairros (id SERIAL PRIMARY KEY, nome VARCHAR(100) NOT NULL, taxa DECIMAL(10,2) NOT NULL DEFAULT 0.00, cidade VARCHAR(100) DEFAULT 'Quatis');
            CREATE TABLE IF NOT EXISTS mesas_ativas (id SERIAL PRIMARY KEY, numero VARCHAR(10) NOT NULL, itens JSONB DEFAULT '[]', status VARCHAR(20) DEFAULT 'Ocupada', data_abertura TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
            
            -- Tabela Atualizada com novos campos de agendamento:
            CREATE TABLE IF NOT EXISTS categorias (
                id SERIAL PRIMARY KEY, nome TEXT, ordem INTEGER, mostrar_cardapio BOOLEAN DEFAULT true,
                dias_semana VARCHAR(50) DEFAULT '', hora_inicio VARCHAR(10) DEFAULT '', hora_fim VARCHAR(10) DEFAULT ''
            );
            
            CREATE TABLE IF NOT EXISTS usuarios (id SERIAL PRIMARY KEY, username VARCHAR(100) UNIQUE, senha VARCHAR(100), cargo VARCHAR(50) DEFAULT 'admin', email VARCHAR(255));
            
            CREATE TABLE IF NOT EXISTS produtos (
                id SERIAL PRIMARY KEY, nome VARCHAR(255), descricao TEXT, preco DECIMAL(10,2), emoji VARCHAR(50),
                categoria VARCHAR(100), grupos_ids JSONB DEFAULT '[]', imagem_url TEXT, venda_por_peso BOOLEAN DEFAULT false,
                tag VARCHAR(50), tipo_promocao VARCHAR(50) DEFAULT 'nenhuma', valor_promocao DECIMAL(10,2) DEFAULT 0,
                promo_dias VARCHAR(50) DEFAULT '', promo_inicio VARCHAR(10) DEFAULT '', promo_fim VARCHAR(10) DEFAULT '',
                estoque INTEGER DEFAULT NULL, ordem INTEGER DEFAULT 0, promo_pdv BOOLEAN DEFAULT false, ativo BOOLEAN DEFAULT true
            );
            
            CREATE TABLE IF NOT EXISTS grupos_adicionais (id SERIAL PRIMARY KEY, nome VARCHAR(255), limite INTEGER, itens JSONB DEFAULT '[]', ativo BOOLEAN DEFAULT true, obrigatorio BOOLEAN DEFAULT false);
            CREATE TABLE IF NOT EXISTS funil_eventos (id SERIAL PRIMARY KEY, evento VARCHAR(50) NOT NULL, produto_nome VARCHAR(255), sessao_id VARCHAR(100), data_hora TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
            
            CREATE TABLE IF NOT EXISTS controle_caixa (id SERIAL PRIMARY KEY, valor_inicial DECIMAL(10,2), valor_informado DECIMAL(10,2), valor_sistema DECIMAL(10,2), data_abertura TIMESTAMP DEFAULT CURRENT_TIMESTAMP, data_fechamento TIMESTAMP, status VARCHAR(20));
            CREATE TABLE IF NOT EXISTS movimentacoes_caixa (id SERIAL PRIMARY KEY, caixa_id INTEGER, tipo VARCHAR(50), valor DECIMAL(10,2), motivo TEXT, data_hora TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
            
            CREATE TABLE IF NOT EXISTS fin_contas_bancarias (
                id SERIAL PRIMARY KEY, nome VARCHAR(100) NOT NULL, saldo_inicial DECIMAL(10,2) DEFAULT 0.00
            );
            
            CREATE TABLE IF NOT EXISTS fin_categorias (
                id SERIAL PRIMARY KEY, nome VARCHAR(100) NOT NULL, tipo VARCHAR(20) NOT NULL, dre_ref VARCHAR(50)
            );
            
            CREATE TABLE IF NOT EXISTS fin_lancamentos (
                id SERIAL PRIMARY KEY, descricao TEXT, valor DECIMAL(10,2), data_vencimento DATE, 
                data_pagamento DATE, status VARCHAR(20) DEFAULT 'Pendente', tipo VARCHAR(20), 
                conta_id INTEGER, categoria_id INTEGER, recorrente BOOLEAN DEFAULT false
            );

            CREATE TABLE IF NOT EXISTS marketing_envios (
                id SERIAL PRIMARY KEY, 
                telefone VARCHAR(20), 
                cliente_nome VARCHAR(100),
                campanha TEXT, 
                data_envio TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            
            -- 👇 NOVO: Tabela do Clube Icesoft (Fidelidade)
            CREATE TABLE IF NOT EXISTS clientes (
                telefone VARCHAR(20) PRIMARY KEY,
                nome VARCHAR(100),
                pontos_acumulados INTEGER DEFAULT 0,
                ultimo_pedido TIMESTAMP,
                data_cadastro TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            
            -- ⭐ NOVA: Tabela de Avaliações (NPS e Qualidade)
            CREATE TABLE IF NOT EXISTS avaliacoes (
                id SERIAL PRIMARY KEY,
                pedido_id INTEGER,
                telefone VARCHAR(20),
                nota_cardapio INTEGER,
                nota_pedido INTEGER,
                observacao TEXT,
                data_hora TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        `);
    })
    .then(async () => {
        // 🛡️ Segurança: Atualiza as tabelas antigas para garantir que os campos existam
        await pool.query("ALTER TABLE usuarios ALTER COLUMN senha TYPE TEXT"); // 🔐 Espaço para senha criptografada
        await pool.query("ALTER TABLE vendas ALTER COLUMN status TYPE TEXT"); // 👇 NOVO: Remove o limite de 20 letras do status para o Robô do Pix conseguir escrever
        await pool.query("ALTER TABLE mesas_ativas ALTER COLUMN numero TYPE TEXT"); // 👇 NOVO: Remove o limite de 10 letras para suportar nomes compridos de clientes nas comandas
        await pool.query("ALTER TABLE categorias ADD COLUMN IF NOT EXISTS dias_semana VARCHAR(50) DEFAULT ''");
        await pool.query("ALTER TABLE categorias ADD COLUMN IF NOT EXISTS hora_inicio VARCHAR(10) DEFAULT ''");
        await pool.query("ALTER TABLE categorias ADD COLUMN IF NOT EXISTS hora_fim VARCHAR(10) DEFAULT ''");
        await pool.query("ALTER TABLE produtos ADD COLUMN IF NOT EXISTS categorias_adicionais JSONB DEFAULT '[]'");
        
        // 📦 NOVAS COLUNAS DO ESTOQUE INTELIGENTE
        await pool.query("ALTER TABLE produtos ADD COLUMN IF NOT EXISTS controlar_estoque BOOLEAN DEFAULT false");
        await pool.query("ALTER TABLE produtos ADD COLUMN IF NOT EXISTS mostrar_estoque BOOLEAN DEFAULT false");
        // 👇 NOVO: Limites personalizados de grupos por produto (Estilo iFood)
        await pool.query("ALTER TABLE produtos ADD COLUMN IF NOT EXISTS limites_grupos JSONB DEFAULT '{}'");
        await pool.query("ALTER TABLE produtos ADD COLUMN IF NOT EXISTS minimos_grupos JSONB DEFAULT '{}'");
        // 👇 NOVO: Adiciona a coluna de custo para o cálculo do CMV Real
        await pool.query("ALTER TABLE produtos ADD COLUMN IF NOT EXISTS custo DECIMAL(10,2) DEFAULT 0.00");
        
        // 🐛 CORREÇÃO BUG DO GRUPO: Garante que as colunas novas existam no banco de dados antigo sem perder os grupos atuais
        await pool.query("ALTER TABLE grupos_adicionais ADD COLUMN IF NOT EXISTS ativo BOOLEAN DEFAULT true");
        await pool.query("ALTER TABLE grupos_adicionais ADD COLUMN IF NOT EXISTS obrigatorio BOOLEAN DEFAULT false");
        await pool.query("ALTER TABLE grupos_adicionais ADD COLUMN IF NOT EXISTS tipo_grupo VARCHAR(30) DEFAULT 'complemento'");
                
        // 📦 NOVO: Cria a tabela de Insumos e a coluna da Ficha Técnica nos Produtos
        await pool.query(`
            CREATE TABLE IF NOT EXISTS insumos (
                id SERIAL PRIMARY KEY,
                nome VARCHAR(255) NOT NULL,
                unidade VARCHAR(20) NOT NULL,
                custo DECIMAL(10,4) DEFAULT 0
            );
        `);
        await pool.query("ALTER TABLE produtos ADD COLUMN IF NOT EXISTS insumos_json JSONB DEFAULT '[]'");
        
        // 👇 NOVO: Cria a coluna de inativação no banco de dados
        await pool.query("ALTER TABLE fin_categorias ADD COLUMN IF NOT EXISTS ativa BOOLEAN DEFAULT true");
        // 🚚 NOVAS COLUNAS PARA FRETE E CUPOM SEPARADOS
        await pool.query("ALTER TABLE vendas ADD COLUMN IF NOT EXISTS taxa_entrega DECIMAL(10,2) DEFAULT 0.00");
        await pool.query("ALTER TABLE vendas ADD COLUMN IF NOT EXISTS desconto DECIMAL(10,2) DEFAULT 0.00");
        await pool.query("ALTER TABLE vendas ADD COLUMN IF NOT EXISTS cupom_usado VARCHAR(50) DEFAULT NULL");
        // 👇 NOVO: Colunas para armazenar o lucro real e baixar o estoque de matérias-primas
        await pool.query("ALTER TABLE vendas ADD COLUMN IF NOT EXISTS custo_real DECIMAL(10,2) DEFAULT 0.00");
        await pool.query("ALTER TABLE insumos ADD COLUMN IF NOT EXISTS estoque DECIMAL(10,4) DEFAULT 0");
        // 👇 NOVA: Aumenta o tamanho da coluna forma_pagamento para caber o texto do Pagamento Dividido
        await pool.query("ALTER TABLE vendas ALTER COLUMN forma_pagamento TYPE TEXT");
        // 💰 NOVO: Coluna inteligente para registrar valores exatos em pagamentos divididos
        await pool.query("ALTER TABLE vendas ADD COLUMN IF NOT EXISTS pagamentos_detalhes JSONB DEFAULT NULL");
        // 👇 NOVO: Colunas do Clube Icesoft nos Produtos
        await pool.query("ALTER TABLE produtos ADD COLUMN IF NOT EXISTS pontos_ganhos INTEGER DEFAULT 0");
        await pool.query("ALTER TABLE produtos ADD COLUMN IF NOT EXISTS pontos_resgate INTEGER DEFAULT 0");
        await pool.query("ALTER TABLE produtos ADD COLUMN IF NOT EXISTS resgate_dinheiro DECIMAL(10,2) DEFAULT 0.00");
        
        // 🍔 NOVO: Colunas para estruturar a Caixa de Combos
        await pool.query("ALTER TABLE produtos ADD COLUMN IF NOT EXISTS is_combo BOOLEAN DEFAULT false");
        await pool.query("ALTER TABLE produtos ADD COLUMN IF NOT EXISTS combo_itens JSONB DEFAULT '[]'");

        // 📍 NOVO: Coordenadas exatas do GPS do cliente para o App do Entregador
        await pool.query("ALTER TABLE vendas ADD COLUMN IF NOT EXISTS cliente_lat DECIMAL(10,7) DEFAULT NULL");
        await pool.query("ALTER TABLE vendas ADD COLUMN IF NOT EXISTS cliente_lng DECIMAL(10,7) DEFAULT NULL");

        // 🛠️ AUTO-CURA AMPLIADA: Sincroniza os contadores de IDs para todas as tabelas de alto fluxo
        try {
            const tabelasCriticas = ['produtos', 'grupos_adicionais', 'categorias', 'insumos', 'bairros', 'cidades', 'fin_lancamentos', 'vendas', 'controle_caixa', 'movimentacoes_caixa', 'funil_eventos', 'fin_categorias', 'fin_contas_bancarias'];
            for (let tabela of tabelasCriticas) {
                await pool.query(`SELECT setval(pg_get_serial_sequence('${tabela}', 'id'), COALESCE(MAX(id), 1), MAX(id) IS NOT NULL) FROM ${tabela};`).catch(()=>null);
            }
            await pool.query("UPDATE produtos SET estoque = NULL WHERE controlar_estoque = false").catch(()=>null);
        } catch (e) { console.log("Aviso: Sincronização de sequências pulada."); }

        console.log("📦 Estrutura do Banco 100% Blindada e Pronta!");
    })
    .catch(err => console.error('❌ Erro no banco:', err));


app.get('/api/relatorios/funil', async (req, res) => {
    try {
        const { inicio, fim } = req.query;
        let filtroSQL = ''; let params = [];
        if (inicio && fim) { 
            // 🛡️ VACINA ANTI-FUSO (FUNIL)
            filtroSQL = " AND (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo')::date BETWEEN $1 AND $2"; 
            params = [inicio, fim]; 
        }
        
        // 👇 A MÁGICA: Agora todas as etapas contam SESSÕES ÚNICAS (Pessoas) em vez de Cliques!
        const visitantes = await pool.query(`SELECT COUNT(DISTINCT sessao_id) FROM funil_eventos WHERE evento = 'Visitou o Cardápio'${filtroSQL}`, params);
        const visualizacoes = await pool.query(`SELECT COUNT(DISTINCT sessao_id) FROM funil_eventos WHERE evento = 'Visualizou Produto'${filtroSQL}`, params);
        const carrinho = await pool.query(`SELECT COUNT(DISTINCT sessao_id) FROM funil_eventos WHERE evento = 'Adicionou ao Carrinho'${filtroSQL}`, params);
        const checkout = await pool.query(`SELECT COUNT(DISTINCT sessao_id) FROM funil_eventos WHERE evento = 'Iniciou Checkout'${filtroSQL}`, params);
        
       // 5. Vendas Reais (Apenas Online - Ignora PDV, Mesas e Apps Terceiros)
        const vendas = await pool.query(`SELECT COUNT(*) FROM vendas WHERE status NOT ILIKE '%cancelad%' AND origem NOT ILIKE '%Balcão%' AND origem NOT ILIKE '%WhatsApp / Telefone%' AND origem NOT ILIKE '%Mesas%' AND origem NOT ILIKE '%iFood%' AND origem NOT ILIKE '%Aiqfome%' ${filtroSQL}`, params);
        
        res.json({ visitantes: parseInt(visitantes.rows[0].count), visualizacoes: parseInt(visualizacoes.rows[0].count), carrinho: parseInt(carrinho.rows[0].count), checkout: parseInt(checkout.rows[0].count), vendas: parseInt(vendas.rows[0].count) });
    } catch (e) { res.status(500).json({ erro: "Erro ao calcular funil" }); }
});

// ==========================================
// 📊 NOVO ENDPOINT: RAIO-X DE PRODUTOS
// ==========================================
app.get('/api/relatorios/raiox-produtos', async (req, res) => {
    try {
        const { inicio, fim } = req.query;
        let filtroSQL = ''; let params = [];
        if (inicio && fim) { 
            // 🛡️ VACINA ANTI-FUSO (RAIO-X)
            filtroSQL = " AND (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo')::date BETWEEN $1 AND $2"; 
            params = [inicio, fim]; 
        }

        // Puxa quantas vezes cada produto foi visualizado na tela do cliente
        const visitas = await pool.query(`
            SELECT produto_nome, COUNT(*) as visitas 
            FROM funil_eventos 
            WHERE evento = 'Visualizou Produto' AND produto_nome IS NOT NULL ${filtroSQL} 
            GROUP BY produto_nome
        `, params);

        res.json({ visitas: visitas.rows });
    } catch (e) { 
        console.error("Erro no Raio-X:", e);
        res.status(500).json({ erro: "Erro ao calcular visitas por produto" }); 
    }
});

app.get('/api/vendas', verificarToken, async (req, res) => {
    try {
        const { inicio, fim } = req.query;
        let querySql = 'SELECT * FROM vendas'; let params = [];
        if (inicio && fim) { 
            // 🛡️ VACINA ANTI-FUSO: Converte UTC para Brasília antes de filtrar a data
            querySql += " WHERE (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo')::date BETWEEN $1 AND $2"; 
            params = [inicio, fim]; 
        }
        querySql += ' ORDER BY data_hora DESC';
        res.json((await pool.query(querySql, params)).rows);
    } catch (e) { res.status(500).json({ erro: "Erro ao buscar vendas" }); }
});

// ==========================================
// 🎟️ NOVO: VALIDAÇÃO DE CUPOM BLINDADA (POR CELULAR)
// ==========================================
app.post('/api/cupons/validar', async (req, res) => {
    try {
        const { codigo, telefone, subtotal } = req.body;
        if (!codigo || !telefone) return res.status(400).json({ erro: "Código e celular são obrigatórios." });

        const config = (await pool.query("SELECT valor FROM configuracoes WHERE chave = 'cupons_delivery'")).rows[0];
        if (!config) return res.status(400).json({ erro: "Nenhum cupom ativo no momento." });

        let cupons = [];
        try { cupons = JSON.parse(config.valor); } catch(e) {}

        const cupom = cupons.find(c => c.codigo.toUpperCase() === codigo.toUpperCase());
        if (!cupom) return res.status(400).json({ erro: "Cupom inválido ou inexistente." });

        // 1. Regra de Valor Mínimo
        if (cupom.minimo > 0 && subtotal < cupom.minimo) {
            return res.status(400).json({ erro: `Este cupom exige pedidos acima de R$ ${cupom.minimo.toFixed(2).replace('.',',')}` });
        }

        // 2. Regra de Validade
        if (cupom.validade) {
            const dataSP = new Date().toLocaleDateString('en-CA', { timeZone: 'America/Sao_Paulo' });
            if (dataSP > cupom.validade) return res.status(400).json({ erro: "Este cupom já expirou!" });
        }

        // 3. Regra de Limite Total do Sistema
        if (cupom.limite > 0 && cupom.usos_atuais >= cupom.limite) {
            return res.status(400).json({ erro: "Este cupom atingiu o limite máximo de usos!" });
        }

        // 4. MÁGICA: A Regra de Público (Exatamente a que você escolhe na tela!)
        const countQuery = await pool.query("SELECT COUNT(*) as total FROM vendas WHERE cliente_telefone = $1 AND status NOT ILIKE '%cancelad%'", [telefone]);
        const totalPedidos = parseInt(countQuery.rows[0].total) || 0;

        // Se for BEMVINDO15 (Só Clientes Novos)
        if (cupom.publico === 'novos' && totalPedidos > 0) {
            return res.status(400).json({ erro: "Exclusivo para a primeira compra!" });
        }
        
        // Se for Só Recorrentes
        if (cupom.publico === 'recorrentes' && totalPedidos === 0) {
            return res.status(400).json({ erro: "Exclusivo para clientes recorrentes!" });
        }

        // Se você escolheu a nova opção "Uso Único", a trava de celular entra em ação
        if (cupom.publico === 'unico') {
            const usoAnterior = await pool.query("SELECT id FROM vendas WHERE cliente_telefone = $1 AND UPPER(cupom_usado) = $2 AND status NOT ILIKE '%cancelad%'", [telefone, codigo.toUpperCase()]);
            if (usoAnterior.rows.length > 0) {
                return res.status(400).json({ erro: "Você já utilizou este cupom!" });
            }
        }
        
        // Se for 'todos', ele passa direto sem nenhuma trava. (Perfeito para Gamificação!)

        res.json({ sucesso: true, cupom });
    } catch (e) {
        console.error("Erro ao validar cupom:", e);
        res.status(500).json({ erro: "Erro interno no servidor." });
    }
});

// ==========================================
// 🔒 HISTÓRICO DO CLIENTE BLINDADO (LGPD)
// ==========================================
app.get('/api/vendas/cliente/:telefone', async (req, res) => {
    try {
        const telLimpo = String(req.params.telefone || '').replace(/\D/g, '').replace(/^55(?=\d{10,11}$)/, '');
        if (!telLimpo) return res.json([]);

        const autenticado = verificarTokenCliente(req, telLimpo);

        if (autenticado) {
            // Cliente autenticado via WhatsApp 2FA: libera dados próprios (sem expor custo_real da loja)
            const result = await pool.query(
                `SELECT id, numero_diario, data_hora, status, valor_total, forma_pagamento, itens,
                        cliente_nome, cliente_telefone, cliente_endereco, cupom_usado, observacoes,
                        (COALESCE(observacoes, '') ILIKE '%FIDELIDADE_VIP%') AS usou_fidelidade
                 FROM vendas 
                 WHERE regexp_replace(regexp_replace(COALESCE(cliente_telefone, ''), '\\D', '', 'g'), '^55(?=\\d{10,11}$)', '') = $1 
                 ORDER BY id DESC`, 
                [telLimpo]
            );
            return res.json(result.rows);
        }

        // Visitante sem login 2FA: devolve APENAS status e dados anônimos p/ rastreio e barrinha de fidelidade
        const resultPublico = await pool.query(
            `SELECT id, numero_diario, data_hora, status, valor_total, cupom_usado,
                    (COALESCE(observacoes, '') ILIKE '%FIDELIDADE_VIP%') AS usou_fidelidade
             FROM vendas 
             WHERE regexp_replace(regexp_replace(COALESCE(cliente_telefone, ''), '\\D', '', 'g'), '^55(?=\\d{10,11}$)', '') = $1 
             ORDER BY id DESC`, 
            [telLimpo]
        );
        res.json(resultPublico.rows);
    } catch (e) {
        res.status(500).json({ erro: "Erro ao buscar histórico do cliente" });
    }
});

// 🔄 ROTA DE SINCRONIZAÇÃO EM TEMPO REAL DOS PONTOS DE TROCA DO CLIENTE (EXIGE LOGIN 2FA)
app.get('/api/clientes/saldo/:telefone', async (req, res) => {
    try {
        const telLimpo = String(req.params.telefone || '').replace(/\D/g, '').replace(/^55(?=\d{10,11}$)/, '');
        if (!telLimpo) return res.json({ pontos_acumulados: 0 });
        if (!verificarTokenCliente(req, telLimpo)) {
            return res.status(401).json({ erro: "Sessão expirada. Faça login novamente no Clube Icesoft." });
        }

        const queryPontos = `
            SELECT COALESCE(SUM(
                CASE 
                    WHEN COALESCE((item->>'pontosUsados')::int, 0) > 0 OR COALESCE(item->>'nome', '') ILIKE '%[RESGATE]%' 
                    THEN -1 * COALESCE((item->>'pontosUsados')::int, 0) * COALESCE((item->>'quantidade')::int, 1)
                    ELSE COALESCE(NULLIF((item->>'pontosGanhos')::int, 0), p.pontos_ganhos, 0) * COALESCE((item->>'quantidade')::int, 1)
                END
            ), 0) AS saldo_real
            FROM vendas v
            CROSS JOIN LATERAL jsonb_array_elements(
                CASE 
                    WHEN jsonb_typeof(v.itens) = 'string' AND (v.itens#>>'{}') LIKE '[%' THEN (v.itens#>>'{}')::jsonb
                    WHEN jsonb_typeof(v.itens) = 'array' THEN v.itens 
                    ELSE '[]'::jsonb 
                END
            ) AS item
            LEFT JOIN produtos p ON p.id = CASE WHEN (item->>'produtoId') ~ '^[0-9]+$' THEN (item->>'produtoId')::int ELSE NULL END
            WHERE regexp_replace(regexp_replace(COALESCE(v.cliente_telefone, ''), '\\D', '', 'g'), '^55(?=\\d{10,11}$)', '') = $1
              AND v.status NOT ILIKE '%cancelad%'
              AND v.status != 'Aguardando Pagamento'
        `;
        const calc = await pool.query(queryPontos, [telLimpo]);
        const saldoReal = Math.max(0, parseInt(calc.rows[0]?.saldo_real) || 0);

        // Atualiza a tabela clientes para manter o banco 100% alinhado
        await pool.query(
            `UPDATE clientes SET pontos_acumulados = $1 
             WHERE regexp_replace(regexp_replace(COALESCE(telefone, ''), '\\D', '', 'g'), '^55(?=\\d{10,11}$)', '') = $2`,
            [saldoReal, telLimpo]
        );

        res.json({ pontos_acumulados: saldoReal });
    } catch (e) {
        console.error("Erro ao sincronizar saldo de pontos:", e);
        res.status(500).json({ erro: "Erro ao consultar saldo" });
    }
});

// ==========================================
// 🎁 ROTAS DO CLUBE ICESOFT (FIDELIDADE / PONTOS E 2FA)
// ==========================================
const codigosAutenticacao = new Map(); // 🧠 Memória temporária para os códigos de WhatsApp

app.post('/api/clientes/solicitar-codigo', limitadorCodigo2FA, async (req, res) => {
    try {
        const { telefone } = req.body;
        if (!telefone) return res.status(400).json({ erro: "Telefone obrigatório." });

        const telChave = String(telefone).replace(/\D/g, '').replace(/^55(?=\d{10,11}$)/, '');
        if (telChave.length < 10 || telChave.length > 11) {
            return res.status(400).json({ erro: "Número de WhatsApp inválido." });
        }

        // 🛡️ Trava de 60 segundos por número para ninguém bombardear um cliente
        const anterior = codigosAutenticacao.get(telChave);
        if (anterior && (Date.now() - anterior.enviadoEm) < 60 * 1000) {
            return res.status(429).json({ erro: "Código já enviado! Aguarde 1 minuto antes de pedir outro." });
        }

        const configQuery = await pool.query('SELECT * FROM integracoes_config LIMIT 1');
        const config = configQuery.rows[0];

        if (!config || !config.zap_url || !config.zap_key || !config.zap_instancia) {
            return res.status(400).json({ erro: "WhatsApp da loja não está configurado para enviar códigos." });
        }

        // Gera código aleatório de 6 dígitos com segurança criptográfica
        const codigo = crypto.randomInt(100000, 1000000).toString();
        
        // Salva na memória por 10 minutos com contador de tentativas
        codigosAutenticacao.set(telChave, {
            codigo,
            expira: Date.now() + 10 * 60 * 1000,
            enviadoEm: Date.now(),
            tentativas: 0
        });

        // Prepara e envia a mensagem
        const texto = `*Icesoft Sorvetes*\n\n🔒 Seu código de acesso ao Clube Fidelidade é: *${codigo}*\n\n_Válido por 10 minutos. Não compartilhe com ninguém._`;
        const telefoneLimpo = "55" + telChave;
        const urlZap = config.zap_url.trim().replace(/\/$/, "");
        const instanciaURL = encodeURIComponent(config.zap_instancia.trim());

        const response = await fetch(`${urlZap}/message/sendText/${instanciaURL}`, {
            method: 'POST',
            headers: { 'apikey': config.zap_key.trim(), 'Content-Type': 'application/json' },
            body: JSON.stringify({ number: telefoneLimpo, text: texto })
        });

        if (!response.ok) throw new Error("Falha na API da Evolution");

        res.json({ sucesso: true });
    } catch (e) {
        console.error("Erro ao enviar código 2FA:", e);
        res.status(500).json({ erro: "Erro ao enviar o código pelo WhatsApp." });
    }
});

app.post('/api/clientes/login', limitadorLoginCliente, async (req, res) => {
    try {
        const { telefone, nome, codigo } = req.body;
        if (!telefone) return res.status(400).json({ erro: "Telefone obrigatório." });

        // 🔐 VERIFICAÇÃO 2FA (Com trava de 5 chutes errados)
        if (!codigo) return res.status(400).json({ erro: "Código de segurança obrigatório." });

        const telChave = String(telefone).replace(/\D/g, '').replace(/^55(?=\d{10,11}$)/, '');
        const dadosAuth = codigosAutenticacao.get(telChave);
        if (!dadosAuth) return res.status(400).json({ erro: "Nenhum código solicitado ou código expirado." });
        if (dadosAuth.expira < Date.now()) {
            codigosAutenticacao.delete(telChave);
            return res.status(400).json({ erro: "Código expirado. Solicite novamente no cardápio." });
        }
        if (dadosAuth.codigo !== String(codigo).trim()) {
            dadosAuth.tentativas = (dadosAuth.tentativas || 0) + 1;
            if (dadosAuth.tentativas >= 5) {
                codigosAutenticacao.delete(telChave);
                return res.status(400).json({ erro: "Muitas tentativas erradas. Solicite um novo código." });
            }
            return res.status(400).json({ erro: "Código inválido. Verifique o número enviado no WhatsApp." });
        }

        // 1. Procura se o cliente já tem cadastro no Clube
        let cliente = (await pool.query('SELECT * FROM clientes WHERE telefone = $1', [telefone])).rows[0];
        
        if (!cliente) {
            // 👇 A MÁGICA DA UNIFICAÇÃO: Se não tem no clube, busca no histórico de vendas antigo!
            let nomeFinal = nome;
            if (!nomeFinal || nomeFinal.trim() === '') {
                const historico = await pool.query("SELECT cliente_nome FROM vendas WHERE cliente_telefone = $1 AND cliente_nome IS NOT NULL AND cliente_nome != '' ORDER BY id DESC LIMIT 1", [telefone]);
                if (historico.rows.length > 0) nomeFinal = historico.rows[0].cliente_nome;
                else nomeFinal = 'Cliente VIP';
            }
            
            cliente = (await pool.query(
                'INSERT INTO clientes (telefone, nome) VALUES ($1, $2) RETURNING *', 
                [telefone, nomeFinal]
            )).rows[0];
        } else if (nome && nome.trim() !== '' && cliente.nome !== nome) {
            // Atualiza só se o cliente fez questão de digitar um nome novo
            cliente = (await pool.query('UPDATE clientes SET nome = $1 WHERE telefone = $2 RETURNING *', [nome, telefone])).rows[0];
        }
        
        // Apaga o código assim que o acesso termina (só segura 2 min se for cliente novo ainda digitando o nome)
        if (cliente.nome !== 'Cliente VIP' || (nome && nome.trim() !== '')) {
            codigosAutenticacao.delete(telChave);
        } else {
            dadosAuth.expira = Math.min(dadosAuth.expira, Date.now() + 2 * 60 * 1000);
        }

        // 🔐 Gera o crachá pessoal do cliente (válido por 30 dias)
        const tokenCliente = jwt.sign(
            { tipo: 'cliente', telefone: telChave },
            SEGREDO_JWT,
            { expiresIn: '30d' }
        );

        res.json({ sucesso: true, cliente, token_cliente: tokenCliente });
    } catch (e) {
        console.error("Erro no login do cliente (Clube Icesoft):", e);
        res.status(500).json({ erro: "Erro interno no servidor." });
    }
});

function ehEquipeLoja(req) {
    const auth = req.headers['authorization'];
    if (!auth) return false;
    try {
        const tokenLimpo = auth.split(' ')[1] || auth;
        const dec = jwt.verify(tokenLimpo, SEGREDO_JWT);
        return Boolean(dec && dec.id && dec.tipo !== 'cliente');
    } catch (e) {
        return false;
    }
}

function isPromocaoAtivaServidor(p) {
    if (!p || !p.tipo_promocao || p.tipo_promocao === 'nenhuma' || !(Number(p.valor_promocao) > 0)) return false;
    if ((!p.promo_dias || p.promo_dias === '') && (!p.promo_inicio || p.promo_inicio === '')) return true;

    const agoraSP = new Date(new Date().toLocaleString('en-US', { timeZone: 'America/Sao_Paulo' }));
    const diaAtual = String(agoraSP.getDay());
    const horaAtualStr = `${String(agoraSP.getHours()).padStart(2, '0')}:${String(agoraSP.getMinutes()).padStart(2, '0')}`;

    if (p.promo_dias && String(p.promo_dias).trim() !== '' && !String(p.promo_dias).includes(diaAtual)) return false;
    if (p.promo_inicio && p.promo_fim && p.promo_inicio !== '' && p.promo_fim !== '') {
        if (horaAtualStr < p.promo_inicio || horaAtualStr > p.promo_fim) return false;
    }
    return true;
}

app.post('/api/vendas', async (req, res) => { 
    try { 
        let { produto_nome, valor_total, total, forma_pagamento, itens, status, cliente_nome, cliente_telefone, cliente_endereco, origem, observacoes, transacao_id, taxa_entrega, desconto, cupom_usado, pagamentos_detalhes, bairro_entrega, cidade_entrega, cliente_lat, cliente_lng } = req.body;
        let valorFinal = Number(valor_total || total || 0);
        let origemFinal = origem || 'Balcão';
        let taxaCalculada = Number(taxa_entrega) || 0;
        let itensParsed = typeof itens === 'string' ? JSON.parse(itens) : (itens || []);

        const vendaInternaEquipe = ehEquipeLoja(req);

        if (!vendaInternaEquipe) {
            // 🛡️ AUDITORIA ANTIFRAUDE PARA PEDIDOS DO CARDÁPIO ONLINE
            if (!Array.isArray(itensParsed) || itensParsed.length === 0) {
                return res.status(400).json({ erro: "Seu carrinho está vazio." });
            }

            // 1. Trava status e origem permitidos para pedidos online
            status = (status === 'Aguardando Pagamento') ? 'Aguardando Pagamento' : 'Pendente Delivery';
            origemFinal = (origemFinal === 'Balcão (App)') ? 'Balcão (App)' : 'Delivery';

            // 2. Carrega tabela oficial de preços, grupos, bairros e configurações
            const [resProds, resGrupos, resConfs, resBairros] = await Promise.all([
                pool.query("SELECT * FROM produtos"),
                pool.query("SELECT id, itens FROM grupos_adicionais"),
                pool.query("SELECT chave, valor FROM configuracoes WHERE chave IN ('cupons_delivery','upsell_desconto','carrossel_upsell','fidelidade_meta','fidelidade_min_ponto','fidelidade_min_resgate','fidelidade_tipo','fidelidade_valor')"),
                pool.query("SELECT nome, cidade, taxa FROM bairros")
            ]);

            const prodsDB = resProds.rows;
            const gruposDB = resGrupos.rows;
            const bairrosDB = resBairros.rows;
            const confMap = {};
            resConfs.rows.forEach(r => { confMap[r.chave] = r.valor; });

            let idsUpsell = [];
            try { idsUpsell = JSON.parse(confMap.carrossel_upsell || '[]').map(Number); } catch (e) {}
            const descUpsellPct = Number(confMap.upsell_desconto) || 0;

            const limparTxt = (t) => String(t || '').replace(/^delivery:\s*/i, '').replace(/^(🔥 oferta:|🎁 \[resgate\])\s*/gi, '').replace(/\\'/g, "'").trim().toLowerCase();

            let subtotalOficial = 0;
            let totalPontosUsadosValidacao = 0;

            for (let item of itensParsed) {
                const qtdItem = Math.max(1, parseInt(item.quantidade) || 1);
                item.quantidade = qtdItem;

                let prod = item.produtoId ? prodsDB.find(p => Number(p.id) === Number(item.produtoId)) : null;
                if (!prod && item.nome) {
                    const nomeSemAdic = limparTxt(String(item.nome).split('(')[0]);
                    prod = prodsDB.find(p => limparTxt(p.nome) === nomeSemAdic);
                }
                if (!prod) {
                    return res.status(400).json({ erro: "Um dos produtos do carrinho não está mais disponível." });
                }

                const ehResgate = Boolean(item.isResgate || Number(item.pontosUsados) > 0 || String(item.nome || '').includes('[RESGATE]'));
                const ehUpsell = String(item.nome || '').includes('🔥 Oferta:');

                let precoBaseOficial = Number(prod.preco) || 0;

                if (ehResgate) {
                    if (!(Number(prod.pontos_resgate) > 0)) {
                        return res.status(400).json({ erro: `O produto "${prod.nome}" não está liberado para troca por pontos.` });
                    }
                    precoBaseOficial = Number(prod.resgate_dinheiro) || 0;
                    item.pontosUsados = Number(prod.pontos_resgate) || 0;
                    item.pontosGanhos = 0;
                    totalPontosUsadosValidacao += item.pontosUsados * qtdItem;
                } else if (ehUpsell && idsUpsell.includes(Number(prod.id)) && descUpsellPct > 0) {
                    precoBaseOficial = Math.max(0, precoBaseOficial - (precoBaseOficial * (descUpsellPct / 100)));
                    item.pontosUsados = 0;
                    item.pontosGanhos = 0;
                } else {
                    if (isPromocaoAtivaServidor(prod)) {
                        if (prod.tipo_promocao === 'porcentagem') precoBaseOficial -= precoBaseOficial * (Number(prod.valor_promocao) / 100);
                        else if (prod.tipo_promocao === 'fixo') precoBaseOficial -= Number(prod.valor_promocao);
                        if (precoBaseOficial < 0) precoBaseOficial = 0;
                    }
                    item.pontosUsados = 0;
                    item.pontosGanhos = Number(prod.pontos_ganhos) || 0;
                }

                // Recalcula adicionais oficiais do item
                let somaAdicOficial = 0;
                const contagemPorAdicional = {};
                if (Array.isArray(item.escolhas) && item.escolhas.length > 0) {
                    for (let esc of item.escolhas) {
                        const gId = esc.grupoId ? Number(esc.grupoId) : (esc.secaoId ? Number(String(esc.secaoId).split('_')[2]) : null);
                        const grupo = gruposDB.find(g => Number(g.id) === gId);
                        if (grupo) {
                            let listaOpt = [];
                            try { listaOpt = typeof grupo.itens === 'string' ? JSON.parse(grupo.itens) : (grupo.itens || []); } catch (e) {}
                            const nomeEscLimpo = limparTxt(esc.nome);
                            const opt = listaOpt.find(o => limparTxt(o.nome) === nomeEscLimpo);
                            if (opt) {
                                const temPromoOpt = opt.em_promocao === true && opt.preco_promocional !== undefined && opt.preco_promocional !== null && !isNaN(Number(opt.preco_promocional));
                                const precoOpt = temPromoOpt ? Number(opt.preco_promocional) : (Number(opt.preco) || 0);
                                const qtdOpt = Math.max(1, parseInt(esc.quantidade) || 1);

                                // 🛡️ Trava antifraude: respeita o limite máximo configurado no adicional
                                const chaveContagem = `${esc.secaoId || gId}::${nomeEscLimpo}`;
                                contagemPorAdicional[chaveContagem] = (contagemPorAdicional[chaveContagem] || 0) + qtdOpt;
                                const limiteItemOficial = Number(opt.limite_max) || 0;
                                if (limiteItemOficial > 0 && contagemPorAdicional[chaveContagem] > limiteItemOficial) {
                                    return res.status(400).json({ erro: `O adicional "${opt.nome}" permite no máximo ${limiteItemOficial} unidade(s) por item.` });
                                }

                                somaAdicOficial += precoOpt * qtdOpt;
                            }
                        }
                    }
                }

                let precoUnitOficial = Number((precoBaseOficial + somaAdicOficial).toFixed(2));
                // Compatibilidade com "Peça de Novo" antigo (sem array de escolhas): nunca permite pagar menos que a base
                if ((!Array.isArray(item.escolhas) || item.escolhas.length === 0) && String(item.nome || '').includes('(') && Number(item.preco) > precoUnitOficial) {
                    precoUnitOficial = Number(Number(item.preco).toFixed(2));
                }

                item.preco = precoUnitOficial;
                subtotalOficial += precoUnitOficial * qtdItem;
            }

            // 3. Se houve resgate de pontos do Clube, valida login 2FA e saldo real no banco
            const telLimpoCheck = String(cliente_telefone || '').replace(/\D/g, '').replace(/^55(?=\d{10,11}$)/, '');
            if (totalPontosUsadosValidacao > 0) {
                if (!verificarTokenCliente(req, telLimpoCheck)) {
                    return res.status(401).json({ erro: "Faça login no Clube Icesoft para usar seus pontos de troca." });
                }
                const calcSaldo = await pool.query(`
                    SELECT COALESCE(SUM(
                        CASE 
                            WHEN COALESCE((item->>'pontosUsados')::int, 0) > 0 OR COALESCE(item->>'nome', '') ILIKE '%[RESGATE]%' 
                            THEN -1 * COALESCE((item->>'pontosUsados')::int, 0) * COALESCE((item->>'quantidade')::int, 1)
                            ELSE COALESCE(NULLIF((item->>'pontosGanhos')::int, 0), p.pontos_ganhos, 0) * COALESCE((item->>'quantidade')::int, 1)
                        END
                    ), 0) AS saldo_real
                    FROM vendas v
                    CROSS JOIN LATERAL jsonb_array_elements(
                        CASE 
                            WHEN jsonb_typeof(v.itens) = 'string' AND (v.itens#>>'{}') LIKE '[%' THEN (v.itens#>>'{}')::jsonb
                            WHEN jsonb_typeof(v.itens) = 'array' THEN v.itens 
                            ELSE '[]'::jsonb 
                        END
                    ) AS item
                    LEFT JOIN produtos p ON p.id = CASE WHEN (item->>'produtoId') ~ '^[0-9]+$' THEN (item->>'produtoId')::int ELSE NULL END
                    WHERE regexp_replace(regexp_replace(COALESCE(v.cliente_telefone, ''), '\\D', '', 'g'), '^55(?=\\d{10,11}$)', '') = $1
                      AND v.status NOT ILIKE '%cancelad%'
                      AND v.status != 'Aguardando Pagamento'
                `, [telLimpoCheck]);
                const saldoRealCli = Math.max(0, parseInt(calcSaldo.rows[0]?.saldo_real) || 0);
                if (saldoRealCli < totalPontosUsadosValidacao) {
                    return res.status(400).json({ erro: `Saldo insuficiente de pontos (você tem ${saldoRealCli} pts).` });
                }
            }

            // 4. Recalcula taxa de entrega oficial (Quatis: sempre grátis | Porto Real: grátis >= R$ 45)
            if (origemFinal === 'Delivery' && (!cliente_endereco || !String(cliente_endereco).toLowerCase().includes('retirada'))) {
                const bAlvo = String(bairro_entrega || '').trim().toLowerCase();
                const cAlvo = String(cidade_entrega || '').trim().toLowerCase();
                const endLower = String(cliente_endereco || '').toLowerCase();
                const ehPortoReal = cAlvo === 'porto real' || endLower.includes('porto real');
                const ehQuatis = cAlvo === 'quatis' || (!ehPortoReal && endLower.includes('quatis'));

                if (ehQuatis) {
                    taxaCalculada = 0;
                } else {
                    let bairroDB = bairrosDB.find(b =>
                        String(b.nome || '').trim().toLowerCase() === bAlvo &&
                        (!cAlvo || String(b.cidade || 'Quatis').trim().toLowerCase() === cAlvo)
                    );
                    if (!bairroDB && bAlvo) {
                        bairroDB = bairrosDB.find(b => String(b.nome || '').trim().toLowerCase() === bAlvo);
                    }
                    if (bairroDB) {
                        taxaCalculada = Number(bairroDB.taxa) || 0;
                    }
                    if (ehPortoReal && subtotalOficial >= 45.00) {
                        taxaCalculada = 0;
                    }
                }
            } else {
                taxaCalculada = 0;
            }

            // 5. Recalcula desconto oficial (Cupom ou Prêmio Fidelidade)
            let descontoOficial = 0;
            let cupomOficial = null;

            if (cupom_usado && String(cupom_usado).trim() !== '') {
                const codUpper = String(cupom_usado).trim().toUpperCase();

                if (codUpper === 'FIDELIDADE_VIP') {
                    const metaFid = Number(confMap.fidelidade_meta) || 10;
                    const minPontoFid = Number(confMap.fidelidade_min_ponto) || 0;
                    const minResgateFid = Number(confMap.fidelidade_min_resgate) || 0;
                    const tipoFid = confMap.fidelidade_tipo || 'fixo';
                    const valFid = Number(confMap.fidelidade_valor) || 0;

                    if (minResgateFid > 0 && subtotalOficial < minResgateFid) {
                        return res.status(400).json({ erro: `Pedido mínimo de R$ ${minResgateFid.toFixed(2).replace('.', ',')} para resgatar o prêmio.` });
                    }

                    const histFid = await pool.query(`
                        SELECT
                            COUNT(CASE WHEN valor_total >= $2 THEN 1 END) AS qualificados,
                            COUNT(CASE WHEN COALESCE(observacoes, '') ILIKE '%FIDELIDADE_VIP%' OR cupom_usado = 'FIDELIDADE_VIP' THEN 1 END) AS usados
                        FROM vendas
                        WHERE regexp_replace(regexp_replace(COALESCE(cliente_telefone, ''), '\\D', '', 'g'), '^55(?=\\d{10,11}$)', '') = $1
                          AND status NOT ILIKE '%cancelad%'
                          AND status != 'Aguardando Pagamento'
                    `, [telLimpoCheck, minPontoFid]);

                    const ganhos = Math.floor((parseInt(histFid.rows[0]?.qualificados) || 0) / metaFid);
                    const usados = parseInt(histFid.rows[0]?.usados) || 0;
                    if (ganhos - usados <= 0) {
                        return res.status(400).json({ erro: "Você não possui prêmio de fidelidade disponível no momento." });
                    }

                    const ehPct = (tipoFid === 'Desconto em %' || tipoFid === 'porcentagem' || tipoFid === '%');
                    descontoOficial = ehPct ? subtotalOficial * (valFid / 100) : valFid;
                    cupomOficial = 'FIDELIDADE_VIP';
                } else {
                    let cuponsLista = [];
                    try { cuponsLista = JSON.parse(confMap.cupons_delivery || '[]'); } catch (e) {}
                    const cupomDB = cuponsLista.find(c => String(c.codigo || '').toUpperCase() === codUpper);
                    if (!cupomDB) {
                        return res.status(400).json({ erro: "Cupom inválido ou expirado." });
                    }
                    if (Number(cupomDB.minimo) > 0 && subtotalOficial < Number(cupomDB.minimo)) {
                        return res.status(400).json({ erro: `Este cupom exige pedidos acima de R$ ${Number(cupomDB.minimo).toFixed(2).replace('.', ',')}.` });
                    }
                    if (cupomDB.validade) {
                        const dataSP = new Date().toLocaleDateString('en-CA', { timeZone: 'America/Sao_Paulo' });
                        if (dataSP > cupomDB.validade) return res.status(400).json({ erro: "Este cupom já expirou!" });
                    }
                    if (Number(cupomDB.limite) > 0 && Number(cupomDB.usos_atuais || 0) >= Number(cupomDB.limite)) {
                        return res.status(400).json({ erro: "Este cupom atingiu o limite máximo de usos." });
                    }
                    if (cupomDB.publico === 'unico') {
                        const jaUsou = await pool.query(
                            `SELECT id FROM vendas WHERE regexp_replace(regexp_replace(COALESCE(cliente_telefone, ''), '\\D', '', 'g'), '^55(?=\\d{10,11}$)', '') = $1 AND UPPER(cupom_usado) = $2 AND status NOT ILIKE '%cancelad%' LIMIT 1`,
                            [telLimpoCheck, codUpper]
                        );
                        if (jaUsou.rows.length > 0) return res.status(400).json({ erro: "Você já utilizou este cupom!" });
                    }
                    const valCup = Number(cupomDB.valor) || 0;
                    descontoOficial = cupomDB.tipo === 'porcentagem' ? subtotalOficial * (valCup / 100) : valCup;
                    cupomOficial = cupomDB.codigo;
                }
            }

            desconto = Number(Math.min(subtotalOficial, Math.max(0, descontoOficial)).toFixed(2));
            cupom_usado = cupomOficial;
            valorFinal = Number(Math.max(0, (subtotalOficial - desconto) + taxaCalculada).toFixed(2));

            // Mantém pagamentos_detalhes e forma_pagamento coerentes com o total oficial
            if (pagamentos_detalhes && typeof pagamentos_detalhes === 'object') {
                const ehDividido = String(forma_pagamento || '').includes('+');
                if (!ehDividido) {
                    const fpLow = String(forma_pagamento || '').toLowerCase();
                    pagamentos_detalhes = {
                        dinheiro: fpLow.includes('dinheiro') ? valorFinal : 0,
                        pix: fpLow.includes('pix') ? valorFinal : 0,
                        cartao: (fpLow.includes('cartão') || fpLow.includes('cartao')) ? valorFinal : 0,
                        outros: (!fpLow.includes('dinheiro') && !fpLow.includes('pix') && !fpLow.includes('cartão') && !fpLow.includes('cartao')) ? valorFinal : 0
                    };
                } else {
                    const partesFp = String(forma_pagamento || '').split(' + ');
                    const somaAtual = (Number(pagamentos_detalhes.dinheiro) || 0) + (Number(pagamentos_detalhes.pix) || 0) + (Number(pagamentos_detalhes.cartao) || 0) + (Number(pagamentos_detalhes.outros) || 0);
                    if (partesFp.length === 2 && Math.abs(somaAtual - valorFinal) > 0.01) {
                        const extrairNome = (txt) => String(txt || '').split(' (R$')[0].trim();
                        const extrairVal = (txt) => {
                            const m = String(txt || '').match(/R\$\s*([\d.,]+)/);
                            return m ? (parseFloat(m[1].replace(/\./g, '').replace(',', '.')) || 0) : 0;
                        };
                        const met1 = extrairNome(partesFp[0]);
                        const met2 = extrairNome(partesFp[1]);
                        let val1 = Number(Math.min(valorFinal, Math.max(0, extrairVal(partesFp[0]))).toFixed(2));
                        let val2 = Number(Math.max(0, valorFinal - val1).toFixed(2));
                        const novosDetalhes = { dinheiro: 0, pix: 0, cartao: 0, outros: 0 };
                        const somarGaveta = (m, v) => {
                            const low = m.toLowerCase();
                            if (low.includes('dinheiro')) novosDetalhes.dinheiro = Number((novosDetalhes.dinheiro + v).toFixed(2));
                            else if (low.includes('pix')) novosDetalhes.pix = Number((novosDetalhes.pix + v).toFixed(2));
                            else if (low.includes('cartão') || low.includes('cartao')) novosDetalhes.cartao = Number((novosDetalhes.cartao + v).toFixed(2));
                            else novosDetalhes.outros = Number((novosDetalhes.outros + v).toFixed(2));
                        };
                        somarGaveta(met1, val1);
                        somarGaveta(met2, val2);
                        pagamentos_detalhes = novosDetalhes;
                        forma_pagamento = `${met1} (R$ ${val1.toFixed(2).replace('.', ',')}) + ${met2} (R$ ${val2.toFixed(2).replace('.', ',')})`;
                    }
                }
            }
        } else {
            // 🚀 PROMOÇÃO: Frete Grátis Porto Real (mantido para pedidos lançados internamente pela equipe)
            if (cliente_endereco && cliente_endereco.toLowerCase().includes('porto real')) {
                let subtotalReal = itensParsed.reduce((soma, item) => soma + (Number(item.preco) * (Number(item.quantidade) || 1)), 0);
                if (subtotalReal >= 45.00) {
                    valorFinal = valorFinal - taxaCalculada; 
                    taxaCalculada = 0;
                }
            }
        }
        
        const queryDiario = await pool.query("SELECT COALESCE(MAX(numero_diario), 0) + 1 AS proximo FROM vendas WHERE data_diaria = CURRENT_DATE");
        const numeroDiario = queryDiario.rows[0].proximo;

        // 🧠 MOTOR DO CMV E PONTOS DO CLUBE
        let custoRealTotal = 0;
        let mapBaixaInsumos = {};
        
        let totalPontosGanhos = 0;
        let totalPontosUsados = 0;

        itensParsed.forEach(item => {
            let qtdProduto = Number(item.quantidade) || 1;
            custoRealTotal += ((Number(item.custo_unitario) || 0) * qtdProduto);
            
            totalPontosGanhos += (Number(item.pontosGanhos) || 0) * qtdProduto;
            totalPontosUsados += (Number(item.pontosUsados) || 0) * qtdProduto;
            
            if (item.insumos && Array.isArray(item.insumos)) {
                item.insumos.forEach(ins => {
                    if (ins.id_insumo) {
                        if (!mapBaixaInsumos[ins.id_insumo]) mapBaixaInsumos[ins.id_insumo] = 0;
                        mapBaixaInsumos[ins.id_insumo] += (Number(ins.qtd) * qtdProduto);
                    }
                });
            }
        });

        // 📍 Valida coordenadas GPS (se o cliente usou localização no checkout)
        const latNum = (cliente_lat !== undefined && cliente_lat !== null && cliente_lat !== '') ? Number(cliente_lat) : null;
        const lngNum = (cliente_lng !== undefined && cliente_lng !== null && cliente_lng !== '') ? Number(cliente_lng) : null;
        const latFinal = (latNum !== null && !isNaN(latNum) && latNum >= -90 && latNum <= 90) ? latNum : null;
        const lngFinal = (lngNum !== null && !isNaN(lngNum) && lngNum >= -180 && lngNum <= 180) ? lngNum : null;

        // 👇 AQUI ENSINAMOS O BANCO A GUARDAR A VENDA (Usando taxaCalculada + GPS exato)
        const vendaInserida = await pool.query(
            `INSERT INTO vendas (produto_nome, valor_total, forma_pagamento, itens, status, cliente_nome, cliente_telefone, cliente_endereco, origem, observacoes, transacao_id, numero_diario, data_diaria, taxa_entrega, desconto, cupom_usado, custo_real, pagamentos_detalhes, cliente_lat, cliente_lng) 
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, CURRENT_DATE, $13, $14, $15, $16, $17, $18, $19) RETURNING id`, 
            [produto_nome, valorFinal, forma_pagamento, JSON.stringify(itensParsed), status || 'Concluída', cliente_nome, cliente_telefone, cliente_endereco, origemFinal, observacoes || '', transacao_id || null, numeroDiario, taxaCalculada, desconto || 0, cupom_usado || null, custoRealTotal, pagamentos_detalhes ? JSON.stringify(pagamentos_detalhes) : null, latFinal, lngFinal]
        );
        const vendaCriadaId = vendaInserida.rows[0]?.id || null;

        // 🛒 RECUPERAÇÃO DE CARRINHO: Se o pedido foi concluído (não é Pix pendente), marca o carrinho como convertido
        if (cliente_telefone && status !== 'Aguardando Pagamento') {
            const telLimpoVenda = String(cliente_telefone).replace(/\D/g, '').replace(/^55(?=\d{10,11}$)/, '');
            if (telLimpoVenda) {
                await pool.query(
                    "UPDATE carrinhos_abandonados SET status = 'convertido', atualizado_em = CURRENT_TIMESTAMP WHERE telefone = $1 AND status = 'ativo'",
                    [telLimpoVenda]
                ).catch(() => null);
            }
        }

        // 🥣 BAIXA DO ESTOQUE DE MATÉRIAS-PRIMAS DA FICHA TÉCNICA
        try {
            for (let id_insumo in mapBaixaInsumos) {
                await pool.query("UPDATE insumos SET estoque = estoque - $1 WHERE id = $2", [mapBaixaInsumos[id_insumo], id_insumo]);
            }
        } catch (erroInsumos) { console.error("❌ Erro ao baixar insumos:", erroInsumos); }

        // 👇 ATUALIZA O SALDO DE PONTOS DE TROCA (PRODUTOS) NO BANCO SEM A TRAVA DO CARTÃO FIDELIDADE
        if (cliente_telefone && cliente_telefone.trim() !== '' && (totalPontosGanhos > 0 || totalPontosUsados > 0)) {
            try {
                await pool.query(
                    `INSERT INTO clientes (telefone, nome, pontos_acumulados, ultimo_pedido) 
                     VALUES ($1, $2, GREATEST(0, $3), CURRENT_TIMESTAMP) 
                     ON CONFLICT (telefone) 
                     DO UPDATE SET pontos_acumulados = GREATEST(0, clientes.pontos_acumulados + $4 - $5), ultimo_pedido = CURRENT_TIMESTAMP`,
                    [cliente_telefone, cliente_nome || 'Cliente', totalPontosGanhos - totalPontosUsados, totalPontosGanhos, totalPontosUsados]
                );
            } catch (errPontos) { console.error("Erro ao atualizar pontos do Clube:", errPontos); }
        }

        // 👇 BAIXA AUTOMÁTICA DO CUPOM (Incrementa uso e soma receita gerada)
        if (cupom_usado && desconto > 0) {
            try {
                const config = (await pool.query("SELECT valor FROM configuracoes WHERE chave = 'cupons_delivery'")).rows[0];
                if (config) {
                    let cupons = JSON.parse(config.valor);
                    let idx = cupons.findIndex(c => c.codigo.toUpperCase() === cupom_usado.toUpperCase());
                    if (idx !== -1) {
                        cupons[idx].usos_atuais = (cupons[idx].usos_atuais || 0) + 1;
                        cupons[idx].receita_gerada = (parseFloat(cupons[idx].receita_gerada) || 0) + parseFloat(valorFinal);
                        await pool.query("UPDATE configuracoes SET valor = $1 WHERE chave = 'cupons_delivery'", [JSON.stringify(cupons)]);
                    }
                }
            } catch (errCupom) { console.error("Erro ao registrar estatísticas do cupom:", errCupom); }
        }

        // 🔔 SÓ emite 'novo_pedido_kanban' (que toca o sininho) se for pedido novo do Cardápio Online!
        if (status === 'Pendente Delivery') {
            io.emit('novo_pedido_kanban', { 
                id: numeroDiario, 
                cliente: cliente_nome, 
                status: status,
                tocar_som: true
            });
        } else {
            // 🔇 Se for venda de Balcão/Mesa ou Pix aguardando, usa o sinal silencioso
            io.emit('status_pedido_atualizado', { 
                id: numeroDiario, 
                status: status || 'Concluída' 
            });
        }

        try {
          let itensComprados = typeof itens === 'string' ? JSON.parse(itens) : (itens || []);
          const queryEstoque = await pool.query("SELECT id, nome, estoque, ativo, controlar_estoque, is_combo, combo_itens FROM produtos");
          let produtosNoBanco = queryEstoque.rows.sort((a, b) => b.nome.length - a.nome.length);

          const limparNomeEstoque = (txt) => (txt || "")
              .replace(/([\u2700-\u27BF]|[\uE000-\uF8FF]|\uD83C[\uDC00-\uDFFF]|\uD83D[\uDC00-\uDFFF]|[\u2011-\u26FF]|\uD83E[\uDD10-\uDDFF])/g, '')
              .replace(/^(delivery:|balcao:|balcão:|🔥 oferta:|🎁 \[resgate\])\s*/gi, '')
              .toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").trim();

          // Agrupa todas as quantidades compradas por ID do produto antes de abater no banco
          let mapBaixaProdutos = {};

          for (let item of itensComprados) {
            let qtd = item.quantidade ? Number(item.quantidade) : 1;
            let nomeRaw = item.nome || item.produto_nome || item.nomeBase || "";
            
            let p = null;
            if (item.produtoId) {
                p = produtosNoBanco.find(prod => Number(prod.id) === Number(item.produtoId));
            }
            if (!p && typeof nomeRaw === 'string' && nomeRaw.trim() !== "") {
                // Compara primeiro o nome base (antes dos parênteses de adicionais) para não confundir adicional com produto
                let nomeBaseLimpo = limparNomeEstoque(nomeRaw.split('(')[0]);
                p = produtosNoBanco.find(prod => limparNomeEstoque(prod.nome) === nomeBaseLimpo);
                
                if (!p) {
                    let nomeBuscaCompleto = limparNomeEstoque(nomeRaw);
                    p = produtosNoBanco.find(prod => nomeBuscaCompleto.includes(limparNomeEstoque(prod.nome)));
                }
            }

            if (p) {
                // 1. Se for um Combo, abre a caixa e abate o estoque de cada produto filho participante
                if (p.is_combo && p.combo_itens) {
                    let filhosCombo = [];
                    try { filhosCombo = typeof p.combo_itens === 'string' ? JSON.parse(p.combo_itens) : p.combo_itens; } catch(e) {}
                    if (Array.isArray(filhosCombo)) {
                        filhosCombo.forEach(filho => {
                            if (filho.produto_id) {
                                let qtdFilho = (Number(filho.quantidade) || 1) * qtd;
                                mapBaixaProdutos[filho.produto_id] = (mapBaixaProdutos[filho.produto_id] || 0) + qtdFilho;
                            }
                        });
                    }
                }
                // 2. Registra a baixa para o próprio produto principal (caso ele tenha controle de estoque)
                mapBaixaProdutos[p.id] = (mapBaixaProdutos[p.id] || 0) + qtd;
            }
          }

          // Executa a baixa consolidada no banco de dados e bloqueia imediatamente se zerar
          for (let idProd in mapBaixaProdutos) {
              let prod = produtosNoBanco.find(x => Number(x.id) === Number(idProd));
              if (prod && prod.controlar_estoque === true) {
                  let qtdAbater = mapBaixaProdutos[idProd];
                  let novoEstoque = (Number(prod.estoque) || 0) - qtdAbater;
                  let continuaAtivo = prod.ativo;
                  if (novoEstoque <= 0) { 
                      novoEstoque = 0; 
                      continuaAtivo = false; // Esgotou: bloqueia para venda na mesma hora
                  }
                  await pool.query("UPDATE produtos SET estoque = $1, ativo = $2 WHERE id = $3", [novoEstoque, continuaAtivo, prod.id]);
              }
          }
        } catch (erroEstoque) { console.error("❌ Erro ao baixar estoque:", erroEstoque); }

        if (cliente_telefone && cliente_telefone.trim() !== '') {
            try {
                const configQuery = await pool.query('SELECT * FROM integracoes_config LIMIT 1');
                const config = configQuery.rows[0];

                // 👇 NOVO: Buscamos o tempo de entrega atualizado estipulado na gestão
                const tempoQuery = await pool.query("SELECT valor FROM configuracoes WHERE chave = 'tempo_entrega'");
                const tempoEstimado = tempoQuery.rows.length > 0 ? tempoQuery.rows[0].valor : '45';

                if (config && config.zap_url && config.zap_key && config.zap_instancia) {
                    const primeiroNome = cliente_nome ? cliente_nome.split(' ')[0] : 'Cliente';
                    let textoPronto = '';
                    let enviarMsg = false;

                    // 🛡️ A MÁGICA: Agora o robô trata as 'Mesas' com a mesma mensagem e fidelidade do 'Balcão'
                    if ((origemFinal.toLowerCase().includes('balcão') || origemFinal.toLowerCase().includes('mesas')) && status === 'Concluída' && config.msg_balcao && config.msg_balcao.trim() !== '') {
                        textoPronto = config.msg_balcao.replace(/{nome}/g, primeiroNome).replace(/{pedido}/g, numeroDiario || 'Novo').replace(/{tempo}/g, tempoEstimado);
                        enviarMsg = true;

                        let resumo = `\n\n*🛒 Resumo da Compra:*\n`;
                        try {
                            // Correção: Nome alterado para itensParaResumo para evitar conflito com a variável principal
                            const itensParaResumo = typeof itens === 'string' ? JSON.parse(itens) : (itens || []);
                            itensParaResumo.forEach(item => { 
                                const qtd = item.quantidade || 1;
                                const precoLinha = Number(item.preco) * qtd; // Mostra o valor total daquela linha
                                resumo += `▪️ ${qtd}x ${item.nome.replace('Delivery: ', '')} - R$ ${precoLinha.toFixed(2).replace('.', ',')}\n`; 
                            });
                        } catch(e) {}
                        resumo += `\n*💰 Total:* R$ ${Number(valorFinal).toFixed(2).replace('.', ',')}`;

                        try {
                            // 👇 Lendo a meta e o valor mínimo do banco de dados (CRM)
                            const configFid = await pool.query("SELECT chave, valor FROM configuracoes WHERE chave IN ('fidelidade_meta', 'fidelidade_min_ponto')");
                            let metaFidelidade = 10;
                            let minPonto = 0;
                            configFid.rows.forEach(r => {
                                if (r.chave === 'fidelidade_meta') metaFidelidade = parseInt(r.valor) || 10;
                                if (r.chave === 'fidelidade_min_ponto') minPonto = Number(r.valor) || 0;
                            });

                            // 👇 O ROBÔ AGORA SÓ CONTA PEDIDOS ACIMA DO VALOR MÍNIMO
                            const countQuery = await pool.query("SELECT COUNT(*) FROM vendas WHERE cliente_telefone = $1 AND status NOT ILIKE '%cancelad%' AND valor_total >= $2", [cliente_telefone, minPonto]);
                            let pontosTotais = parseInt(countQuery.rows[0].count) || 0;
                            
                            let pontosAtuais = pontosTotais % metaFidelidade;
                            if (pontosAtuais === 0 && pontosTotais > 0) pontosAtuais = metaFidelidade;
                            
                            // Progresso Dotado: +1 selo de boas-vindas já carimbado (ex: 6 espaços, mesmas 5 compras)
                            const selosExibidos = pontosAtuais + 1;
                            const totalEspacos = metaFidelidade + 1;
                            let bolinhasVerdes = '🟢'.repeat(selosExibidos);
                            let bolinhasVermelhas = '🔴'.repeat(Math.max(0, totalEspacos - selosExibidos));
                            
                            // Avisa o cliente educadamente se a compra não pontuou
                            if (Number(valorFinal) < minPonto) {
                                resumo += `\n\n⚠️ *Aviso de Fidelidade:*\nEsta compra não atingiu o mínimo de R$ ${minPonto.toFixed(2).replace('.', ',')} para pontuar.\nSeu progresso continua: ${bolinhasVerdes}${bolinhasVermelhas} (${selosExibidos}/${totalEspacos})\n`;
                            } else {
                                resumo += `\n\n🎁 *Seu Progresso de Fidelidade (${selosExibidos}/${totalEspacos}):*\n${bolinhasVerdes}${bolinhasVermelhas}\n`;
                            }

                            if (pontosAtuais === metaFidelidade && pontosTotais > 0 && Number(valorFinal) >= minPonto) {
                                resumo += `🎉 *Parabéns!* Você completou sua cartela! O seu próximo pedido tem prêmio!`;
                            } else if (Number(valorFinal) >= minPonto) {
                                resumo += `Faltam apenas ${metaFidelidade - pontosAtuais} pedidos para o seu prêmio!`;
                            }
                        } catch(erroFid) {}
                        textoPronto += resumo;
                    } else if (status !== 'Aguardando Pagamento' && config.msg_recebido && config.msg_recebido.trim() !== '') {
                        textoPronto = config.msg_recebido.replace(/{nome}/g, primeiroNome).replace(/{pedido}/g, numeroDiario || 'Novo').replace(/{tempo}/g, tempoEstimado);
                        enviarMsg = true;
                    }

                    if (enviarMsg) {
                        const telefoneLimpo = "55" + cliente_telefone.replace(/\D/g, '');
                        const urlZap = config.zap_url.trim().replace(/\/$/, "");
                        const instanciaURL = encodeURIComponent(config.zap_instancia.trim());
                        fetch(`${urlZap}/message/sendText/${instanciaURL}`, {
                            method: 'POST', headers: { 'apikey': config.zap_key.trim(), 'Content-Type': 'application/json' },
                            body: JSON.stringify({ number: telefoneLimpo, text: textoPronto })
                        }).catch(err => console.log("⚠️ Erro msg recebido/balcao (Silenciado):", err.message));
                    }
                }
            } catch (errZap) {}
        }
        let valorPixOficial = valorFinal;
        if (String(forma_pagamento || '').includes('+') && pagamentos_detalhes && Number(pagamentos_detalhes.pix) > 0) {
            valorPixOficial = Number(Number(pagamentos_detalhes.pix).toFixed(2));
        }

        res.status(201).json({
            sucesso: true,
            venda_id: vendaCriadaId,
            valor_total: valorFinal,
            valor_pix: valorPixOficial
        });
    } catch (erroGeral) { res.status(500).json({ erro: "Erro interno" }); }
});


// ==========================================
// 🛑 ATUALIZAR STATUS DA VENDA (COM DEVOLUÇÃO DE ESTOQUE E ESTORNO FINANCEIRO)
// ==========================================
app.put('/api/vendas/:id/status', async (req, res) => { 
    try { 
        const novoStatus = req.body.status;
        const retornarEstoque = req.body.retornar_estoque !== false; // Padrão é true
        const idVenda = req.params.id;

        // 1. Pega a venda ANTES de alterar para saber os itens e valores
        const vendaQuery = await pool.query("SELECT * FROM vendas WHERE id = $1", [idVenda]);
        const venda = vendaQuery.rows[0];

        // 2. Altera o status no banco
        await pool.query("UPDATE vendas SET status = $1 WHERE id = $2", [novoStatus, idVenda]); 

        // 🔇 Sinal exclusivo de mudança de etapa (Atualiza o Kanban e o App do Entregador sem acionar sininhos)
        io.emit('status_pedido_atualizado', { 
            id: venda ? (venda.numero_diario || venda.id) : idVenda, 
            cliente: venda ? venda.cliente_nome : 'Cliente', 
            status: novoStatus 
        });

        res.json({ sucesso: true });

        // ==========================================
        // 🛡️ MÁGICA DA AUDITORIA: ESTORNO E ESTOQUE
        // ==========================================
        if (novoStatus.toLowerCase().includes('cancelad') && venda) {
            // A. Devolve os produtos e insumos para o estoque SE solicitado na tela
            if (retornarEstoque) {
                try {
                    let itensComprados = typeof venda.itens === 'string' ? JSON.parse(venda.itens) : (venda.itens || []);
                    
                    // 1. Devolve as MATÉRIAS-PRIMAS (Motor da Ficha Técnica)
                    let mapDevolucaoInsumos = {};
                    itensComprados.forEach(item => {
                        let qtdProduto = Number(item.quantidade) || 1;
                        if (item.insumos && Array.isArray(item.insumos)) {
                            item.insumos.forEach(ins => {
                                if (ins.id_insumo) {
                                    if (!mapDevolucaoInsumos[ins.id_insumo]) mapDevolucaoInsumos[ins.id_insumo] = 0;
                                    mapDevolucaoInsumos[ins.id_insumo] += (Number(ins.qtd) * qtdProduto);
                                }
                            });
                        }
                    });

                    for (let id_insumo in mapDevolucaoInsumos) {
                        await pool.query("UPDATE insumos SET estoque = estoque + $1 WHERE id = $2", [mapDevolucaoInsumos[id_insumo], id_insumo]);
                    }

                    // 2. Devolve os PRODUTOS SIMPLES (Motor Antigo)
                    const queryEstoque = await pool.query("SELECT id, nome, estoque FROM produtos");
                    let produtosNoBanco = queryEstoque.rows.sort((a, b) => b.nome.length - a.nome.length);

                    for (let item of itensComprados) {
                        let qtd = item.quantidade ? Number(item.quantidade) : 1;
                        let nomeRaw = item.nome || item.produto_nome || item.nomeBase || "";
                        if (typeof nomeRaw === 'string' && nomeRaw.trim() !== "") {
                            let nomeBusca = nomeRaw.replace(/([\u2700-\u27BF]|[\uE000-\uF8FF]|\uD83C[\uDC00-\uDFFF]|\uD83D[\uDC00-\uDFFF]|[\u2011-\u26FF]|\uD83E[\uDD10-\uDDFF])/g, '').toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").trim();
                            let p = produtosNoBanco.find(prod => {
                                let nomeBD = prod.nome.replace(/([\u2700-\u27BF]|[\uE000-\uF8FF]|\uD83C[\uDC00-\uDFFF]|\uD83D[\uDC00-\uDFFF]|[\u2011-\u26FF]|\uD83E[\uDD10-\uDDFF])/g, '').toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").trim();
                                return nomeBusca.includes(nomeBD);
                            });
                            if (p && p.estoque !== null) {
                                let novoEstoque = Number(p.estoque) + qtd; 
                                await pool.query("UPDATE produtos SET estoque = $1, ativo = true WHERE id = $2", [novoEstoque, p.id]);
                            }
                        }
                    }
                } catch(e) { console.error("Erro no estoque do estorno:", e); }
            }

            // B. Estorno Financeiro Inteligente (Verifica a máquina do tempo do caixa)
            try {
                const caixaQuery = await pool.query("SELECT status FROM controle_caixa WHERE data_abertura <= $1 AND (data_fechamento >= $1 OR data_fechamento IS NULL) ORDER BY id DESC LIMIT 1", [venda.data_hora]);
                if (caixaQuery.rows.length > 0 && caixaQuery.rows[0].status === 'Fechado') {
                    let catResult = await pool.query("SELECT id FROM fin_categorias WHERE dre_ref = 'deducoes' LIMIT 1");
                    const catId = catResult.rows[0]?.id;
                    
                    let contaId = null;
                    if (venda.forma_pagamento.toLowerCase().includes('dinheiro')) {
                        const c = await pool.query("SELECT id FROM fin_contas_bancarias WHERE nome ILIKE '%Caixa Físico%' LIMIT 1");
                        if(c.rows.length>0) contaId = c.rows[0].id;
                    } else {
                        const c = await pool.query("SELECT id FROM fin_contas_bancarias WHERE nome ILIKE '%Transição%' LIMIT 1");
                        if(c.rows.length>0) contaId = c.rows[0].id;
                    }

                    const dataFormatada = new Date().toLocaleDateString('en-CA', { timeZone: 'America/Sao_Paulo' });
                    await pool.query(`
                        INSERT INTO fin_lancamentos (descricao, valor, data_vencimento, status, tipo, categoria_id, conta_id)
                        VALUES ($1, $2, $3, 'Pago', 'Despesa', $4, $5)
                    `, [`[Estorno] Cancelamento Pedido #${venda.id}`, venda.valor_total, dataFormatada, catId, contaId]);
                }
            } catch(e) { console.error("Erro no estorno financeiro:", e); }
        }
        // ==========================================

        // ==========================================
        // MENSAGERIA DE WHATSAPP
        // ==========================================
        if (venda && venda.cliente_telefone && venda.cliente_telefone.trim() !== '') {
            // 👇 MUDANÇA AQUI: Trazemos todas as mensagens salvas na integração, incluindo a nova 'msg_retirada'
            const configQuery = await pool.query('SELECT * FROM integracoes_config LIMIT 1');
            const config = configQuery.rows[0];

            // Buscamos o tempo de entrega estipulado na gestão
            const tempoQuery = await pool.query("SELECT valor FROM configuracoes WHERE chave = 'tempo_entrega'");
            const tempoEstimado = tempoQuery.rows.length > 0 ? tempoQuery.rows[0].valor : '45';

            if (config && config.zap_url && config.zap_key && config.zap_instancia) {
                let textoMensagem = null;
                if (novoStatus === 'A Preparar' && config.msg_aceito) textoMensagem = config.msg_aceito;
                else if (novoStatus === 'Saiu p/ Entrega' && config.msg_entrega) textoMensagem = config.msg_entrega;
                // 👇 MUDANÇA AQUI: Ensinamos o robô a pegar a mensagem certa para o novo status!
                else if (novoStatus === 'Pronto para Retirada' && config.msg_retirada) textoMensagem = config.msg_retirada; 
                else if (novoStatus === 'Entregue' && config.msg_concluido) textoMensagem = config.msg_concluido;

                if (textoMensagem) {
                    const primeiroNome = venda.cliente_nome ? venda.cliente_nome.split(' ')[0] : 'Cliente';
                    // 👇 NOVO: Substitui a variável {tempo} pelo tempo real no texto
                    let textoPronto = textoMensagem.replace(/{nome}/g, primeiroNome).replace(/{pedido}/g, venda.numero_diario || venda.id).replace(/{tempo}/g, tempoEstimado);

                    if (novoStatus === 'A Preparar') {
                        let resumo = `\n\n*🛒 Resumo do seu pedido:*\n`;
                        try {
                            const itens = typeof venda.itens === 'string' ? JSON.parse(venda.itens) : venda.itens;
                            itens.forEach(item => { 
                                const qtd = item.quantidade || 1;
                                const precoLinha = Number(item.preco) * qtd; // Multiplica pela quantidade para não confundir o cliente
                                resumo += `▪️ ${qtd}x ${item.nome.replace('Delivery: ', '')} - R$ ${precoLinha.toFixed(2).replace('.', ',')}\n`; 
                            });
                        } catch(e) {}
                        resumo += `\n*💰 Total:* R$ ${Number(venda.valor_total).toFixed(2).replace('.', ',')}`;
                        resumo += `\n*💳 Pagamento:* ${venda.forma_pagamento}`;
                        if (venda.cliente_endereco && !venda.cliente_endereco.includes('Retirada')) resumo += `\n*📍 Entrega:* ${venda.cliente_endereco}`;
                        else resumo += `\n*🏬 Retirada na Loja*`;
                        if (venda.observacoes && venda.observacoes.trim() !== '') resumo += `\n*📝 Obs:* ${venda.observacoes}`;

                        try {
                            // 👇 Lendo a meta e o valor mínimo do banco de dados (CRM)
                            const configFid = await pool.query("SELECT chave, valor FROM configuracoes WHERE chave IN ('fidelidade_meta', 'fidelidade_min_ponto')");
                            let metaFidelidade = 10;
                            let minPonto = 0;
                            configFid.rows.forEach(r => {
                                if (r.chave === 'fidelidade_meta') metaFidelidade = parseInt(r.valor) || 10;
                                if (r.chave === 'fidelidade_min_ponto') minPonto = Number(r.valor) || 0;
                            });

                            // 👇 O ROBÔ AGORA SÓ CONTA PEDIDOS ACIMA DO VALOR MÍNIMO
                            const countQuery = await pool.query("SELECT COUNT(*) FROM vendas WHERE cliente_telefone = $1 AND status NOT ILIKE '%cancelad%' AND valor_total >= $2", [venda.cliente_telefone, minPonto]);
                            let pontosTotais = parseInt(countQuery.rows[0].count) || 0;
                            
                            let pontosAtuais = pontosTotais % metaFidelidade; 
                            if (pontosAtuais === 0 && pontosTotais > 0) pontosAtuais = metaFidelidade;

                            // Progresso Dotado: +1 selo de boas-vindas já carimbado (ex: 6 espaços, mesmas 5 compras)
                            const selosExibidos = pontosAtuais + 1;
                            const totalEspacos = metaFidelidade + 1;
                            let bolinhasVerdes = '🟢'.repeat(selosExibidos);
                            let bolinhasVermelhas = '🔴'.repeat(Math.max(0, totalEspacos - selosExibidos));

                            // Avisa o cliente educadamente se a compra não pontuou
                            if (Number(venda.valor_total) < minPonto) {
                                resumo += `\n\n⚠️ *Aviso de Fidelidade:*\nEsta compra não atingiu o mínimo de R$ ${minPonto.toFixed(2).replace('.', ',')} para pontuar.\nSeu progresso continua: ${bolinhasVerdes}${bolinhasVermelhas} (${selosExibidos}/${totalEspacos})\n`;
                            } else {
                                resumo += `\n\n🎁 *Seu Progresso de Fidelidade (${selosExibidos}/${totalEspacos}):*\n${bolinhasVerdes}${bolinhasVermelhas}\n`;
                            }
                            
                            if (pontosAtuais === metaFidelidade && pontosTotais > 0 && Number(venda.valor_total) >= minPonto) {
                                resumo += `🎉 *Parabéns!* Você completou sua cartela! O seu próximo pedido tem prêmio!`;
                            } else if (Number(venda.valor_total) >= minPonto) {
                                resumo += `Faltam apenas ${metaFidelidade - pontosAtuais} pedidos para o seu prêmio!`;
                            }
                        } catch(erroFid) {
                            console.error("Erro ao calcular fidelidade:", erroFid);
                        }

                        textoPronto += resumo;
                    }

                    const telefoneLimpo = "55" + venda.cliente_telefone.replace(/\D/g, '');
                    const url = config.zap_url.trim().replace(/\/$/, "");
                    const instanciaURL = encodeURIComponent(config.zap_instancia.trim());

                    fetch(`${url}/message/sendText/${instanciaURL}`, {
                        method: 'POST', headers: { 'apikey': config.zap_key.trim(), 'Content-Type': 'application/json' },
                        body: JSON.stringify({ number: telefoneLimpo, text: textoPronto })
                    }).catch(err => console.error("⚠️ Robô falhou:", err));
                }
            }
        }
    } catch (e) { console.error("Erro status:", e); }
});

// ==========================================
// ♻️ RESTAURAR PEDIDO CANCELADO (VOLTA PARA O KANBAN)
// ==========================================
app.put('/api/vendas/:id/restaurar', async (req, res) => {
    try {
        const idVenda = req.params.id;
        const venda = (await pool.query("SELECT * FROM vendas WHERE id = $1", [idVenda])).rows[0];

        if (!venda) return res.status(404).json({ erro: "Pedido não encontrado" });

        // 1. Volta o status para a fila da cozinha
        await pool.query("UPDATE vendas SET status = 'A Preparar' WHERE id = $1", [idVenda]);

        // 2. Baixa o estoque novamente (já que o robô faxineiro havia devolvido)
        try {
            let itensComprados = typeof venda.itens === 'string' ? JSON.parse(venda.itens) : (venda.itens || []);
            let mapBaixaInsumos = {};

            itensComprados.forEach(item => {
                let qtdProduto = Number(item.quantidade) || 1;
                if (item.insumos && Array.isArray(item.insumos)) {
                    item.insumos.forEach(ins => {
                        if (ins.id_insumo) {
                            if (!mapBaixaInsumos[ins.id_insumo]) mapBaixaInsumos[ins.id_insumo] = 0;
                            mapBaixaInsumos[ins.id_insumo] += (Number(ins.qtd) * qtdProduto);
                        }
                    });
                }
            });

            for (let id_insumo in mapBaixaInsumos) {
                await pool.query("UPDATE insumos SET estoque = estoque - $1 WHERE id = $2", [mapBaixaInsumos[id_insumo], id_insumo]);
            }

            const queryEstoque = await pool.query("SELECT id, nome, estoque, ativo FROM produtos");
            let produtosNoBanco = queryEstoque.rows;

            for (let item of itensComprados) {
                let qtd = item.quantidade ? Number(item.quantidade) : 1;
                let nomeBusca = (item.nome || item.produto_nome || item.nomeBase || "").replace(/([\u2700-\u27BF]|[\uE000-\uF8FF]|\uD83C[\uDC00-\uDFFF]|\uD83D[\uDC00-\uDFFF]|[\u2011-\u26FF]|\uD83E[\uDD10-\uDDFF])/g, '').toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").trim();
                
                if (nomeBusca) {
                    let p = produtosNoBanco.find(prod => prod.nome.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").trim().includes(nomeBusca));
                    if (p && p.estoque !== null && p.estoque > 0) {
                        let novoEstoque = Number(p.estoque) - qtd;
                        let continuaAtivo = p.ativo;
                        if (novoEstoque <= 0) { novoEstoque = 0; continuaAtivo = false; }
                        await pool.query("UPDATE produtos SET estoque = $1, ativo = $2 WHERE id = $3", [novoEstoque, continuaAtivo, p.id]);
                    }
                }
            }
        } catch(errEstoque) { console.error("Erro ao abater estoque na restauração:", errEstoque); }

        // 3. Atualiza o Kanban silenciosamente
        io.emit('status_pedido_atualizado', {
            id: venda.numero_diario || venda.id,
            cliente: venda.cliente_nome,
            status: 'A Preparar'
        });

        res.json({ sucesso: true });
    } catch (e) {
        console.error("Erro ao restaurar pedido:", e);
        res.status(500).json({ erro: "Erro ao restaurar" });
    }
});

// ==========================================
// 💳 CORRIGIR FORMA DE PAGAMENTO (AUDITORIA INTELIGENTE)
// ==========================================
app.put('/api/vendas/:id/pagamento', async (req, res) => {
    try {
        const { forma_pagamento } = req.body;
        
        // 1. Pega a venda ANTES de alterar para comparar as formas de pagamento
        const vendaQuery = await pool.query("SELECT * FROM vendas WHERE id = $1", [req.params.id]);
        const venda = vendaQuery.rows[0];
        if (!venda) return res.status(404).json({erro: "Venda não encontrada"});

        // 2. Salva a nova forma de pagamento
        await pool.query("UPDATE vendas SET forma_pagamento = $1 WHERE id = $2", [forma_pagamento, req.params.id]);
        res.json({ sucesso: true });

        // 🛡️ MÁGICA DA AUDITORIA: Transferência retroativa de saldo
        try {
            const caixaQuery = await pool.query("SELECT status FROM controle_caixa WHERE data_abertura <= $1 AND (data_fechamento >= $1 OR data_fechamento IS NULL) ORDER BY id DESC LIMIT 1", [venda.data_hora]);
            if (caixaQuery.rows.length > 0 && caixaQuery.rows[0].status === 'Fechado') {
                // O caixa já tinha fechado. Precisamos mover o dinheiro manualmente!
                const eraDinheiro = venda.forma_pagamento.toLowerCase().includes('dinheiro');
                const virouDinheiro = forma_pagamento.toLowerCase().includes('dinheiro');
                
                if (eraDinheiro !== virouDinheiro) {
                    const contaFisico = (await pool.query("SELECT id FROM fin_contas_bancarias WHERE nome ILIKE '%Caixa Físico%' LIMIT 1")).rows[0]?.id;
                    const contaTrans = (await pool.query("SELECT id FROM fin_contas_bancarias WHERE nome ILIKE '%Transição%' LIMIT 1")).rows[0]?.id;
                    let catResult = await pool.query("SELECT id FROM fin_categorias WHERE dre_ref = 'movimentacao_interna' LIMIT 1");
                    const catId = catResult.rows[0]?.id;
                    const dataFormatada = new Date().toLocaleDateString('en-CA', { timeZone: 'America/Sao_Paulo' });

                    if (eraDinheiro && !virouDinheiro) {
                        // Tira do Físico (Despesa), põe na Transição (Receita)
                        await pool.query("INSERT INTO fin_lancamentos (descricao, valor, data_vencimento, status, tipo, categoria_id, conta_id) VALUES ($1, $2, $3, 'Pago', 'Despesa', $4, $5)", [`[Auditoria] Correção Pagamento #${venda.id}`, venda.valor_total, dataFormatada, catId, contaFisico]);
                        await pool.query("INSERT INTO fin_lancamentos (descricao, valor, data_vencimento, status, tipo, categoria_id, conta_id) VALUES ($1, $2, $3, 'Pago', 'Receita', $4, $5)", [`[Auditoria] Correção Pagamento #${venda.id}`, venda.valor_total, dataFormatada, catId, contaTrans]);
                    } else if (!eraDinheiro && virouDinheiro) {
                        // Tira da Transição (Despesa), põe no Físico (Receita)
                        await pool.query("INSERT INTO fin_lancamentos (descricao, valor, data_vencimento, status, tipo, categoria_id, conta_id) VALUES ($1, $2, $3, 'Pago', 'Despesa', $4, $5)", [`[Auditoria] Correção Pagamento #${venda.id}`, venda.valor_total, dataFormatada, catId, contaTrans]);
                        await pool.query("INSERT INTO fin_lancamentos (descricao, valor, data_vencimento, status, tipo, categoria_id, conta_id) VALUES ($1, $2, $3, 'Pago', 'Receita', $4, $5)", [`[Auditoria] Correção Pagamento #${venda.id}`, venda.valor_total, dataFormatada, catId, contaFisico]);
                    }
                }
            }
        } catch(e) { console.error("Erro na auditoria de pagamento", e); }

    } catch (e) {
        console.error("Erro ao atualizar pagamento:", e);
        res.status(500).json({ erro: "Erro ao atualizar pagamento" });
    }
});

app.post('/api/login', limitadorLogin, async (req, res) => {
    try {
        const username = String(req.body.username || '').trim();
        const senhaDigitada = String(req.body.senha || '');
        if (!username || !senhaDigitada) {
            return res.status(400).json({ sucesso: false, erro: "Preencha usuário e senha." });
        }

        const resultado = await pool.query('SELECT * FROM usuarios WHERE username = $1 OR email = $1 LIMIT 1', [username]);
        if (resultado.rows.length === 0) {
            return res.status(401).json({ sucesso: false, erro: "Incorreto" });
        }

        const usuario = resultado.rows[0];
        let senhaValida = false;

        if (String(usuario.senha || '').startsWith('scrypt:')) {
            senhaValida = verificarSenhaHash(senhaDigitada, usuario.senha);
        } else if (usuario.senha === senhaDigitada) {
            // 🔐 Migração automática: converte a senha antiga em texto puro para hash criptografado
            senhaValida = true;
            const senhaCripto = gerarHashSenha(senhaDigitada);
            await pool.query('UPDATE usuarios SET senha = $1 WHERE id = $2', [senhaCripto, usuario.id]);
            console.log(`🔐 Senha do usuário '${usuario.username}' criptografada automaticamente!`);
        }

        if (senhaValida) {
            const tokenReal = jwt.sign({ id: usuario.id, cargo: usuario.cargo }, SEGREDO_JWT, { expiresIn: '8h' });
            res.json({ sucesso: true, token: tokenReal, cargo: usuario.cargo, usuario_id: usuario.id });
        } else {
            res.status(401).json({ sucesso: false, erro: "Incorreto" });
        }
    } catch (e) { res.status(500).json({ erro: "Erro" }); }
});

app.put('/api/usuarios/:id', verificarToken, async (req, res) => {
    try {
        if (req.usuario.cargo !== 'admin' && Number(req.usuario.id) !== Number(req.params.id)) {
            return res.status(403).json({ erro: "Sem permissão para alterar este usuário." });
        }
        const { novo_username, novo_email, nova_senha } = req.body;
        const user = (await pool.query('SELECT * FROM usuarios WHERE id = $1', [req.params.id])).rows[0];
        if (!user) return res.status(404).json({ erro: "Não encontrado" });
        const senhaFinal = nova_senha ? gerarHashSenha(nova_senha) : user.senha;
        await pool.query('UPDATE usuarios SET username = $1, email = $2, senha = $3 WHERE id = $4', [novo_username || user.username, novo_email || user.email, senhaFinal, req.params.id]);
        res.json({ sucesso: true });
    } catch (e) { res.status(500).json({ erro: "Erro" }); }
});

// ==========================================
// 🏆 RANKING DOS MAIS VENDIDOS (VITRINE)
// ==========================================
app.get('/api/ranking', async (req, res) => {
    try { 
        const query = `
            SELECT 
                TRIM(SPLIT_PART(REPLACE(COALESCE(item->>'nome', item->>'nomeBase', ''), 'Delivery: ', ''), '(', 1)) as nome, 
                SUM(COALESCE((item->>'quantidade')::int, 1)) as quantidade 
            FROM vendas, jsonb_array_elements(
                CASE 
                    WHEN jsonb_typeof(itens) = 'string' AND (itens#>>'{}') LIKE '[%' THEN (itens#>>'{}')::jsonb
                    WHEN jsonb_typeof(itens) = 'array' THEN itens 
                    ELSE '[]'::jsonb 
                END
            ) AS item 
            WHERE status NOT ILIKE '%cancelad%' 
            AND COALESCE(item->>'nome', item->>'nomeBase', '') NOT ILIKE '%Taxa de Entrega%'
            GROUP BY nome 
            ORDER BY quantidade DESC 
            LIMIT 10
        `;
        res.json((await pool.query(query)).rows); 
    } catch (e) { 
        res.status(500).send("Erro"); 
    }
});

// ==========================================
// 🏆 NOVO: RANKING DOS TOP 3 ADICIONAIS MAIS VENDIDOS (COM CACHE DE 10 MIN)
// ==========================================
let cacheRankingAdicionais = { dados: null, expiraEm: 0 };

app.get('/api/ranking/adicionais', async (req, res) => {
    try {
        if (cacheRankingAdicionais.dados && Date.now() < cacheRankingAdicionais.expiraEm) {
            return res.json(cacheRankingAdicionais.dados);
        }

        const vendasQuery = await pool.query(`SELECT itens FROM vendas WHERE status NOT ILIKE '%cancelad%'`);
        const contagem = {};
        
        vendasQuery.rows.forEach(venda => {
            let itens = venda.itens;
            if (typeof itens === 'string') {
                try { itens = JSON.parse(itens); } catch(e) { return; }
            }
            if (Array.isArray(itens)) {
                itens.forEach(item => {
                    const nomeProduto = item.nome || '';
                    // Extrai apenas o que está entre parênteses (ex: "Açaí (Morango, Nutella)")
                    if (nomeProduto.includes('(') && nomeProduto.includes(')')) {
                        const complementosStr = nomeProduto.substring(nomeProduto.indexOf('(') + 1, nomeProduto.lastIndexOf(')'));
                        const listaComplementos = complementosStr.split(',').map(a => a.trim()).filter(a => a !== '');
                        
                        listaComplementos.forEach(adc => {
                            contagem[adc] = (contagem[adc] || 0) + (item.quantidade || 1);
                        });
                    }
                });
            }
        });
        
        // Ordena do maior para o menor e pega os 3 primeiros
        const top3 = Object.entries(contagem)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 3)
            .map(entry => entry[0]);

        cacheRankingAdicionais = { dados: top3, expiraEm: Date.now() + 10 * 60 * 1000 };
        res.json(top3);
    } catch (e) {
        console.error("Erro no ranking de adicionais:", e);
        res.status(500).json({ erro: "Erro ao buscar ranking" });
    }
});

app.get('/api/caixa/status', async (req, res) => { try { res.json((await pool.query('SELECT * FROM controle_caixa ORDER BY id DESC LIMIT 1')).rows[0] || { status: 'Fechado' }); } catch (e) { res.status(500).json({ erro: "Erro" }); } });
app.post('/api/caixa/abrir', async (req, res) => { try { res.json({ sucesso: true, caixa: (await pool.query("INSERT INTO controle_caixa (valor_inicial, status) VALUES ($1, 'Aberto') RETURNING *", [req.body.valor_inicial || 0])).rows[0] }); } catch (e) { res.status(500).json({ erro: "Erro" }); } });


// ==========================================
// 🔒 FECHAMENTO DE CAIXA COM INJEÇÃO FINANCEIRA (CONTA DE TRANSIÇÃO, RETIRADAS E SUPRIMENTOS)
// ==========================================
app.put('/api/caixa/fechar/:id', async (req, res) => {
    try {
        // 1. Fecha o caixa e captura a data exata no banco de dados
        const resultCaixa = await pool.query(
            "UPDATE controle_caixa SET status = 'Fechado', data_fechamento = CURRENT_TIMESTAMP, valor_informado = $1, valor_sistema = $2 WHERE id = $3 RETURNING *",
            [req.body.valor_informado || 0, req.body.valor_sistema || 0, req.params.id]
        );
        const caixa = resultCaixa.rows[0];

        // 2. Busca todas as vendas finalizadas durante o turno deste caixa
        const vendasQuery = await pool.query(`
            SELECT forma_pagamento, valor_total, pagamentos_detalhes
            FROM vendas
            WHERE data_hora >= $1 AND data_hora <= $2 AND status NOT ILIKE '%cancelad%'
        `, [caixa.data_abertura, caixa.data_fechamento]);

        let totalDinheiro = 0;
        let totalPix = 0;
        let totalCartaoOutros = 0;

        vendasQuery.rows.forEach(v => {
            if (v.pagamentos_detalhes) {
                // Lê o DNA exato dos pagamentos divididos separando Pix de Cartão
                const pd = typeof v.pagamentos_detalhes === 'string' ? JSON.parse(v.pagamentos_detalhes) : v.pagamentos_detalhes;
                totalDinheiro += parseFloat(pd.dinheiro || 0);
                totalPix += parseFloat(pd.pix || 0);
                totalCartaoOutros += parseFloat(pd.cartao || 0) + parseFloat(pd.outros || 0);
            } else {
                // Sistema antigo (Retrocompatibilidade)
                const valor = parseFloat(v.valor_total);
                const fp = (v.forma_pagamento || '').toLowerCase();
                if (fp.includes('dinheiro')) {
                    totalDinheiro += valor;
                } else if (fp.includes('pix')) {
                    totalPix += valor;
                } else {
                    totalCartaoOutros += valor;
                }
            }
        });

        // 3. 👇 BUSCA TODAS AS MOVIMENTAÇÕES (Sangrias e Suprimentos) deste caixa
        await pool.query("ALTER TABLE movimentacoes_caixa ADD COLUMN IF NOT EXISTS categoria_id INTEGER");
        const movQuery = await pool.query(`
            SELECT tipo, valor, motivo, categoria_id FROM movimentacoes_caixa 
            WHERE caixa_id = $1
        `, [caixa.id]);

        // 4. Garante que a Categoria "Invisível" (Conta Transitória) exista para não duplicar no DRE
        let catResult = await pool.query("SELECT id FROM fin_categorias WHERE dre_ref = 'movimentacao_interna' LIMIT 1");
        if (catResult.rows.length === 0) {
            catResult = await pool.query("INSERT INTO fin_categorias (nome, tipo, dre_ref) VALUES ('Transferência / Fechamento', 'Receita', 'movimentacao_interna') RETURNING id");
        }
        const categoriaId = catResult.rows[0].id;

        // 5. Garante que as contas de Banco existem
        let contaFisicoResult = await pool.query("SELECT id FROM fin_contas_bancarias WHERE nome ILIKE '%Caixa Físico%' LIMIT 1");
        if (contaFisicoResult.rows.length === 0) {
            contaFisicoResult = await pool.query("INSERT INTO fin_contas_bancarias (nome, saldo_inicial) VALUES ('Caixa Físico (Gaveta)', 0) RETURNING id");
        }
        const contaFisicoId = contaFisicoResult.rows[0].id;

        let contaTransicaoResult = await pool.query("SELECT id FROM fin_contas_bancarias WHERE nome ILIKE '%Transição%' LIMIT 1");
        if (contaTransicaoResult.rows.length === 0) {
            contaTransicaoResult = await pool.query("INSERT INTO fin_contas_bancarias (nome, saldo_inicial) VALUES ('Conta de Transição (A Receber)', 0) RETURNING id");
        }
        const contaTransicaoId = contaTransicaoResult.rows[0].id;

        // 6. Injeta no Financeiro silenciosamente
        const promessasLancamentos = [];

        // 🛡️ A VACINA ANTI-FUSO HORÁRIO: Extrai a data baseando-se estritamente no fuso de São Paulo/Brasília
        const dataFormatada = new Date(caixa.data_fechamento).toLocaleDateString('en-CA', { timeZone: 'America/Sao_Paulo' }); // Resulta sempre em "YYYY-MM-DD" perfeito

        // A. Injeta as Vendas em Dinheiro
        if (totalDinheiro > 0) {
            promessasLancamentos.push(pool.query(`
                INSERT INTO fin_lancamentos (descricao, valor, data_vencimento, status, tipo, categoria_id, conta_id)
                VALUES ($1, $2, $3, 'Pago', 'Receita', $4, $5)
            `, [`Fechamento de Caixa #${caixa.id} (Dinheiro)`, totalDinheiro, dataFormatada, categoriaId, contaFisicoId]));
        }

        // B1. Injeta o Lote de PIX na Conta de Transição (Pronto para auditar)
        if (totalPix > 0) {
            promessasLancamentos.push(pool.query(`
                INSERT INTO fin_lancamentos (descricao, valor, data_vencimento, status, tipo, categoria_id, conta_id)
                VALUES ($1, $2, $3, 'Pago', 'Receita', $4, $5)
            `, [`Fechamento de Caixa #${caixa.id} (PIX)`, totalPix, dataFormatada, categoriaId, contaTransicaoId]));
        }

        // B2. Injeta o Lote de Cartões na Conta de Transição (Pronto para auditar e descontar taxa)
        if (totalCartaoOutros > 0) {
            promessasLancamentos.push(pool.query(`
                INSERT INTO fin_lancamentos (descricao, valor, data_vencimento, status, tipo, categoria_id, conta_id)
                VALUES ($1, $2, $3, 'Pago', 'Receita', $4, $5)
            `, [`Fechamento de Caixa #${caixa.id} (Cartões)`, totalCartaoOutros, dataFormatada, categoriaId, contaTransicaoId]));
        }

        // C. Injeta Sangrias e Suprimentos com as categorias corretas (Estilo Yampa)
        movQuery.rows.forEach(mov => {
            const ehSangria = mov.tipo.toLowerCase() === 'sangria';
            const tipoFin = ehSangria ? 'Despesa' : 'Receita';
            const desc = ehSangria ? `[Sangria] ${mov.motivo || 'Retirada de Caixa'}` : `[Suprimento] ${mov.motivo || 'Entrada de Caixa'}`;
            const catParaUsar = mov.categoria_id ? mov.categoria_id : categoriaId; 

            promessasLancamentos.push(pool.query(`
                INSERT INTO fin_lancamentos (descricao, valor, data_vencimento, status, tipo, categoria_id, conta_id)
                VALUES ($1, $2, $3, 'Pago', $4, $5, $6)
            `, [desc, parseFloat(mov.valor), dataFormatada, tipoFin, catParaUsar, contaFisicoId]));
        });

        await Promise.all(promessasLancamentos);

        res.json({ sucesso: true, caixa });
    } catch (e) {
        console.error("Erro no fechamento com financeiro:", e);
        res.status(500).json({ erro: "Erro interno no fechamento" });
    }
});

app.post('/api/caixa/movimentacao', async (req, res) => { 
    try { 
        // 🛡️ Garante que a coluna da categoria exista no banco
        await pool.query("ALTER TABLE movimentacoes_caixa ADD COLUMN IF NOT EXISTS categoria_id INTEGER");
        res.json({ 
            sucesso: true, 
            movimentacao: (await pool.query(
                "INSERT INTO movimentacoes_caixa (caixa_id, tipo, valor, motivo, categoria_id) VALUES ($1, $2, $3, $4, $5) RETURNING *", 
                [req.body.caixa_id, req.body.tipo, req.body.valor, req.body.motivo, req.body.categoria_id || null]
            )).rows[0] 
        }); 
    } catch (e) { res.status(500).json({ erro: "Erro" }); } 
});

app.get('/api/caixa/resumo/:id', async (req, res) => {
    try {
        const caixa = (await pool.query('SELECT * FROM controle_caixa WHERE id = $1', [req.params.id])).rows[0];
        if (!caixa) return res.status(404).json({ erro: "Não encontrado" });
        
        // 🧠 A MÁGICA DO RESUMO: Lê o pagamento dividido sem inflar os valores
        const vendasQuery = await pool.query(`SELECT forma_pagamento, valor_total, pagamentos_detalhes FROM vendas WHERE status NOT ILIKE '%cancelad%' AND data_hora >= $1`, [caixa.data_abertura]);
        let vendasDinheiro = 0;
        vendasQuery.rows.forEach(v => {
            if (v.pagamentos_detalhes) {
                const pd = typeof v.pagamentos_detalhes === 'string' ? JSON.parse(v.pagamentos_detalhes) : v.pagamentos_detalhes;
                vendasDinheiro += parseFloat(pd.dinheiro || 0);
            } else if (v.forma_pagamento && v.forma_pagamento.toLowerCase().includes('dinheiro')) {
                vendasDinheiro += parseFloat(v.valor_total);
            }
        });

        const movs = (await pool.query(`SELECT tipo, COALESCE(SUM(valor), 0) as total FROM movimentacoes_caixa WHERE caixa_id = $1 GROUP BY tipo`, [req.params.id])).rows;
        let suprimentos = 0, sangrias = 0;
        movs.forEach(r => { if (r.tipo === 'Suprimento') suprimentos = parseFloat(r.total); if (r.tipo === 'Sangria') sangrias = parseFloat(r.total); });
        res.json({ fundo: parseFloat(caixa.valor_inicial) || 0, vendas_dinheiro: vendasDinheiro, suprimentos, sangrias, esperado: (parseFloat(caixa.valor_inicial) || 0) + vendasDinheiro + suprimentos - sangrias });
    } catch (e) { res.status(500).json({ erro: "Erro" }); }
});

app.get('/api/caixa/historico', async (req, res) => {
  try {
    // 1. Corrige o fuso horário na busca do banco de dados (para o mês não virar meia-noite antes da hora)
    const caixas = (await pool.query(`SELECT * FROM controle_caixa WHERE status = 'Fechado' AND TO_CHAR(data_fechamento AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo', 'YYYY-MM') = $1 ORDER BY data_fechamento DESC`, [req.query.mes])).rows;
    let historico = [];
    for (let c of caixas) {
        // 🧠 A MÁGICA DO HISTÓRICO: Destrincha os pagamentos divididos
        const vendasFeitas = (await pool.query(`SELECT forma_pagamento, valor_total, pagamentos_detalhes FROM vendas WHERE status NOT ILIKE '%cancelad%' AND data_hora >= $1 AND data_hora <= $2`, [c.data_abertura, c.data_fechamento])).rows;
        
        let vendasDinheiro = 0, vendasCartao = 0, vendasPix = 0;
        vendasFeitas.forEach(v => {
            if (v.pagamentos_detalhes) {
                const pd = typeof v.pagamentos_detalhes === 'string' ? JSON.parse(v.pagamentos_detalhes) : v.pagamentos_detalhes;
                vendasDinheiro += parseFloat(pd.dinheiro || 0);
                vendasCartao += parseFloat(pd.cartao || 0);
                vendasPix += parseFloat(pd.pix || 0);
            } else if (v.forma_pagamento) {
                const fp = v.forma_pagamento.toLowerCase();
                if (fp.includes('dinheiro')) vendasDinheiro += parseFloat(v.valor_total);
                else if (fp.includes('cartão') || fp.includes('cartao')) vendasCartao += parseFloat(v.valor_total);
                else if (fp.includes('pix')) vendasPix += parseFloat(v.valor_total);
            }
        });
        
        const despesas = parseFloat((await pool.query(`SELECT COALESCE(SUM(valor), 0) as total FROM movimentacoes_caixa WHERE caixa_id = $1 AND LOWER(TRIM(tipo)) = 'sangria'`, [c.id])).rows[0].total) || 0;
        
        // 2. O PULO DO GATO: Forçamos a formatação em texto usando o fuso horário oficial de São Paulo / Brasília
        historico.push({ 
            id: c.id, 
            dataAbertura: c.data_abertura ? new Date(c.data_abertura).toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo', dateStyle: 'short', timeStyle: 'short' }) : 'Sem registro', 
            dataFechamento: c.data_fechamento ? new Date(c.data_fechamento).toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo', dateStyle: 'short', timeStyle: 'short' }) : 'Sem registro', 
            totalCartao: vendasCartao, 
            totalDinheiro: vendasDinheiro, 
            totalPix: vendasPix, 
            totalDespesas: despesas 
        });
    }
    res.json(historico);
  } catch (e) { res.status(500).json({ erro: "Erro" }); }
});

app.get('/api/caixa/:id/detalhes', async (req, res) => {
  try {
    const caixa = (await pool.query('SELECT * FROM controle_caixa WHERE id = $1', [req.params.id])).rows[0];
    if (!caixa) return res.status(404).json({ erro: "Não encontrado" });
    const movimentacoes = (await pool.query('SELECT * FROM movimentacoes_caixa WHERE caixa_id = $1 ORDER BY id DESC', [req.params.id])).rows;
    let vendas = caixa.data_abertura && caixa.data_fechamento ? (await pool.query('SELECT * FROM vendas WHERE data_hora >= $1 AND data_hora <= $2 ORDER BY data_hora DESC', [caixa.data_abertura, caixa.data_fechamento])).rows : [];
    res.json({ caixa, movimentacoes, vendas });
  } catch (e) { res.status(500).json({ erro: "Erro" }); }
});

app.get('/api/mesas', async (req, res) => { try { res.json((await pool.query('SELECT * FROM mesas_ativas ORDER BY numero ASC')).rows); } catch (e) { res.status(500).json({ erro: "Erro" }); } });

app.post('/api/mesas', async (req, res) => { 
    try { 
        const novaMesa = (await pool.query("INSERT INTO mesas_ativas (numero, itens) VALUES ($1, $2) RETURNING *", [req.body.numero, JSON.stringify(req.body.itens || [])])).rows[0]; 
        io.emit('novo_pedido_kanban', { id: 'Mesa/Comanda ' + req.body.numero, cliente: 'Novo Lançamento', status: 'A Preparar' }); // 📢 Mágica: Avisa a Cozinha!
        res.status(201).json(novaMesa); 
    } catch (e) { res.status(500).json({ erro: "Erro" }); } 
});

app.put('/api/mesas/:id', async (req, res) => { 
    try { 
        const mesa = (await pool.query("UPDATE mesas_ativas SET itens = $1 WHERE id = $2 RETURNING *", [JSON.stringify(req.body.itens), req.params.id])).rows[0]; 
        io.emit('novo_pedido_kanban', { id: 'Mesa/Comanda ' + mesa.numero, cliente: 'Adição de Itens', status: 'A Preparar' }); // 📢 Mágica: Avisa a Cozinha!
        res.json(mesa); 
    } catch (e) { res.status(500).json({ erro: "Erro" }); } 
});

app.delete('/api/mesas/:id', async (req, res) => { try { await pool.query('DELETE FROM mesas_ativas WHERE id = $1', [req.params.id]); res.json({ sucesso: true }); } catch (e) { res.status(500).json({ erro: "Erro" }); } });

// ==========================================
// 🖨️ PONTE DE IMPRESSÃO REMOTA (CELULAR -> PC)
// ==========================================
app.post('/api/imprimir/comanda', async (req, res) => {
    try {
        // O servidor recebe do celular e "grita" para o PC
        io.emit('imprimir_pedido_pc', req.body); 
        res.json({ sucesso: true });
    } catch (e) { 
        res.status(500).json({ erro: "Erro ao enviar comando de impressão" }); 
    }
});

app.put('/api/produtos/:id/estoque', async (req, res) => { 
    try { 
        const novoEstoque = Math.max(0, Number(req.body.estoque) || 0);
        // Se colocou estoque maior que zero, ativa o produto na hora (true). Se zerou, bloqueia (false).
        const novoStatusAtivo = novoEstoque > 0;
        
        await pool.query(
            'UPDATE produtos SET estoque = $1, ativo = $2, controlar_estoque = true WHERE id = $3', 
            [novoEstoque, novoStatusAtivo, req.params.id]
        ); 
        res.json({ sucesso: true, estoque: novoEstoque, ativo: novoStatusAtivo }); 
    } catch (e) { 
        res.status(500).json({erro: "Erro"}); 
    } 
});
app.get('/api/status', (req, res) => res.json({ mensagem: "✅ Motor v5.0 pronto!" }));

// ==========================================
// 🥣 API DE INSUMOS (MATÉRIAS-PRIMAS)
// ==========================================
app.get('/api/insumos', async (req, res) => { try { res.json((await pool.query('SELECT * FROM insumos ORDER BY nome ASC')).rows); } catch (e) { res.status(500).json({erro:"Erro"}); }});
app.post('/api/insumos', async (req, res) => { try { res.json({ sucesso: true, insumo: (await pool.query('INSERT INTO insumos (nome, unidade, custo, estoque) VALUES ($1, $2, $3, $4) RETURNING *', [req.body.nome, req.body.unidade, req.body.custo || 0, req.body.estoque || 0])).rows[0] }); } catch (e) { res.status(500).json({erro:"Erro"}); } });
app.delete('/api/insumos/:id', async (req, res) => { try { await pool.query('DELETE FROM insumos WHERE id = $1', [req.params.id]); res.json({ sucesso: true }); } catch (e) { res.status(500).json({erro:"Erro"}); }});

// 👇 NOVO: Rota para sobrescrever o estoque na Conferência (Inventário)
app.put('/api/insumos/:id/sincronizar', async (req, res) => {
    try {
        await pool.query('UPDATE insumos SET estoque = $1 WHERE id = $2', [parseFloat(req.body.estoque) || 0, req.params.id]);
        res.json({ sucesso: true });
    } catch (e) { res.status(500).json({erro: "Erro ao sincronizar estoque"}); }
});

// 🍔 Recalcula e sincroniza a coluna produtos.custo de todos os Combos ativos/cadastrados
async function recalcularCustoCombos(dbClient = pool) {
    const resProd = await dbClient.query(
        "SELECT id, custo, insumos_json, is_combo, combo_itens FROM produtos"
    );
    const porId = {};
    resProd.rows.forEach(p => { porId[Number(p.id)] = p; });

    const parseArr = (val) => {
        if (Array.isArray(val)) return val;
        if (typeof val === 'string') {
            try {
                const parsed = JSON.parse(val);
                return Array.isArray(parsed) ? parsed : [];
            } catch (e) { return []; }
        }
        return [];
    };

    const calcularCustoUnitario = (idProd, visitados = new Set()) => {
        const idNum = Number(idProd);
        const prod = porId[idNum];
        if (!prod || visitados.has(idNum)) return 0;
        visitados.add(idNum);

        const ficha = parseArr(prod.insumos_json);
        let custoProprio = 0;
        if (ficha.length > 0) {
            ficha.forEach(ins => {
                custoProprio += (Number(ins.qtd) || 0) * (Number(ins.custo_unitario) || 0);
            });
        } else if (!prod.is_combo) {
            custoProprio = Number(prod.custo) || 0;
        }

        if (!prod.is_combo) return custoProprio;

        const filhos = parseArr(prod.combo_itens);
        if (filhos.length === 0) {
            return ficha.length > 0 ? custoProprio : (Number(prod.custo) || 0);
        }

        let custoFilhos = 0;
        filhos.forEach(filho => {
            const qtdFilho = Number(filho.quantidade) || 1;
            custoFilhos += calcularCustoUnitario(filho.produto_id, new Set(visitados)) * qtdFilho;
        });

        return custoProprio + custoFilhos;
    };

    for (let prod of resProd.rows) {
        if (!prod.is_combo) continue;
        const filhos = parseArr(prod.combo_itens);
        if (filhos.length === 0) continue;

        const novoCusto = Number(calcularCustoUnitario(prod.id).toFixed(2));
        const custoAtual = Number(prod.custo) || 0;

        if (Math.abs(novoCusto - custoAtual) > 0.001) {
            await dbClient.query(
                "UPDATE produtos SET custo = $1 WHERE id = $2",
                [novoCusto, prod.id]
            );
        }
    }
}

// 👇 NOVO: Rota para Lançar Compra / Abastecer Estoque (Integrada ao Financeiro)
app.put('/api/insumos/:id/abastecer', async (req, res) => {
    try {
        const { quantidade, valor_total, lancar_financeiro, conta_id, categoria_id, status_pagamento, data_vencimento } = req.body;
        const qtd = parseFloat(quantidade);
        const valor = parseFloat(valor_total);
        
        if (isNaN(qtd) || qtd <= 0 || isNaN(valor) || valor < 0) return res.status(400).json({erro: "Valores inválidos"});

        // A MÁGICA FINANCEIRA: Descobre o novo preço de custo unitário baseado na última compra
        const custo_unitario = valor / qtd;

        // Atualiza o banco: Soma a quantidade na geladeira e atualiza o custo por grama/unidade
        const result = await pool.query(
            'UPDATE insumos SET estoque = COALESCE(estoque, 0) + $1, custo = $2 WHERE id = $3 RETURNING *',
            [qtd, custo_unitario, req.params.id]
        );
        const insumoAtualizado = result.rows[0];

        // 💰 INTEGRAÇÃO ESTOQUE -> FINANCEIRO: Cria a despesa automaticamente no DRE e no Banco escolhido
        if (lancar_financeiro && valor > 0 && insumoAtualizado) {
            const dataLanc = data_vencimento || new Date().toLocaleDateString('en-CA', { timeZone: 'America/Sao_Paulo' });
            const statusFinal = status_pagamento || 'Pago';
            const descCompra = `[Compra Estoque] ${insumoAtualizado.nome} (${qtd}${insumoAtualizado.unidade})`;

            await pool.query(`
                INSERT INTO fin_lancamentos (descricao, valor, data_vencimento, data_pagamento, status, tipo, categoria_id, conta_id)
                VALUES ($1, $2, $3, $4, $5, 'Despesa', $6, $7)
            `, [
                descCompra,
                valor,
                dataLanc,
                statusFinal === 'Pago' ? dataLanc : null,
                statusFinal,
                categoria_id || null,
                conta_id || null
            ]);
        }

        // 👇 INÍCIO DA CORREÇÃO: ATUALIZAR O CUSTO NAS FICHAS TÉCNICAS
        try {
            const idInsumoNum = Number(req.params.id);
            
            // 1. Vasculha e atualiza o custo dentro dos Produtos
            const produtos = await pool.query("SELECT id, insumos_json, custo FROM produtos WHERE insumos_json IS NOT NULL");
            for (let p of produtos.rows) {
                let insumos;
                try { insumos = typeof p.insumos_json === 'string' ? JSON.parse(p.insumos_json) : (p.insumos_json || []); } catch(e) { continue; }
                if (!Array.isArray(insumos)) continue;
                
                let mudou = false;
                let novoCustoTotal = 0;
                
                insumos.forEach(ins => {
                    if (Number(ins.id_insumo) === idInsumoNum) {
                        ins.custo_unitario = custo_unitario; // Atualiza o preço da Ficha!
                        mudou = true;
                    }
                    novoCustoTotal += (Number(ins.qtd) * Number(ins.custo_unitario));
                });
                
                if (mudou) {
                    await pool.query(
                        "UPDATE produtos SET insumos_json = $1, custo = $2 WHERE id = $3",
                        [JSON.stringify(insumos), novoCustoTotal, p.id]
                    );
                }
            }

            // 2. Vasculha e atualiza o custo dentro dos Grupos (Adicionais)
            const grupos = await pool.query("SELECT id, itens FROM grupos_adicionais WHERE itens IS NOT NULL");
            for (let g of grupos.rows) {
                let itens;
                try { itens = typeof g.itens === 'string' ? JSON.parse(g.itens) : (g.itens || []); } catch(e) { continue; }
                if (!Array.isArray(itens)) continue;
                
                let mudouGrupo = false;
                
                itens.forEach(item => {
                    let insumosItem;
                    try { insumosItem = typeof item.insumos_json === 'string' ? JSON.parse(item.insumos_json) : (item.insumos_json || []); } catch(e) { return; }
                    if (!Array.isArray(insumosItem)) return;
                    
                    let mudouItem = false;
                    insumosItem.forEach(ins => {
                        if (Number(ins.id_insumo) === idInsumoNum) {
                            ins.custo_unitario = custo_unitario; // Atualiza o preço da Ficha!
                            mudouItem = true;
                            mudouGrupo = true;
                        }
                    });
                    if (mudouItem) {
                        item.insumos_json = JSON.stringify(insumosItem);
                    }
                });
                
                if (mudouGrupo) {
                    await pool.query(
                        "UPDATE grupos_adicionais SET itens = $1 WHERE id = $2",
                        [JSON.stringify(itens), g.id]
                    );
                }
            }
        await recalcularCustoCombos(pool);
        } catch (erroFicha) {
            console.error("Erro ao atualizar fichas técnicas:", erroFicha);
        }
        // 👆 FIM DA CORREÇÃO

        res.json({ sucesso: true, insumo: result.rows[0] });
    } catch (e) {
        console.error("Erro ao abastecer:", e);
        res.status(500).json({erro: "Erro ao abastecer insumo"});
    }
});

app.get('/api/produtos', async (req, res) => { try { res.json((await pool.query('SELECT * FROM produtos ORDER BY ordem ASC, id ASC')).rows.map(p => ({...p, preco: parseFloat(p.preco)}))); } catch (e) { res.status(500).json({erro:"Erro"}); }});
app.put('/api/produtos/ordem', async (req, res) => { try { for (let p of req.body) { await pool.query('UPDATE produtos SET ordem = $1 WHERE id = $2', [p.ordem, p.id]); } res.json({ sucesso: true }); } catch (e) { res.status(500).json({erro: "Erro"}); } });

// ==========================================
// 🧮 MÓDULO DE PRECIFICAÇÃO (ATUALIZAÇÕES EM LOTE)
// ==========================================

// 1. Atualiza o custo de insumos em lote SEM mexer na quantidade do estoque e recalcula todas as fichas técnicas
app.put('/api/insumos/custos-lote', async (req, res) => {
    let client;
    try {
        const itens = Array.isArray(req.body.itens) ? req.body.itens : [];
        if (itens.length === 0) return res.status(400).json({ erro: "Nenhum insumo enviado para atualizar." });

        client = await pool.connect();
        await client.query('BEGIN');

        const mapaNovosCustos = {};
        for (let item of itens) {
            const idNum = Number(item.id);
            const custoNum = parseFloat(item.custo);
            if (!idNum || isNaN(custoNum) || custoNum < 0) continue;
            await client.query('UPDATE insumos SET custo = $1 WHERE id = $2', [custoNum, idNum]);
            mapaNovosCustos[idNum] = custoNum;
        }

        // Recalcula a ficha técnica de todos os Produtos que usam os insumos alterados
        const produtos = await client.query("SELECT id, insumos_json FROM produtos WHERE insumos_json IS NOT NULL");
        for (let p of produtos.rows) {
            let insumos;
            try { insumos = typeof p.insumos_json === 'string' ? JSON.parse(p.insumos_json) : (p.insumos_json || []); } catch (e) { continue; }
            if (!Array.isArray(insumos) || insumos.length === 0) continue;

            let mudou = false;
            let novoCustoTotal = 0;
            insumos.forEach(ins => {
                const idIns = Number(ins.id_insumo);
                if (mapaNovosCustos[idIns] !== undefined) {
                    ins.custo_unitario = mapaNovosCustos[idIns];
                    mudou = true;
                }
                novoCustoTotal += (Number(ins.qtd) || 0) * (Number(ins.custo_unitario) || 0);
            });

            if (mudou) {
                await client.query(
                    "UPDATE produtos SET insumos_json = $1, custo = $2 WHERE id = $3",
                    [JSON.stringify(insumos), Number(novoCustoTotal.toFixed(2)), p.id]
                );
            }
        }

        // Recalcula a ficha técnica de todos os Adicionais dentro dos Grupos
        const grupos = await client.query("SELECT id, itens FROM grupos_adicionais WHERE itens IS NOT NULL");
        for (let g of grupos.rows) {
            let itensGrupo;
            try { itensGrupo = typeof g.itens === 'string' ? JSON.parse(g.itens) : (g.itens || []); } catch (e) { continue; }
            if (!Array.isArray(itensGrupo) || itensGrupo.length === 0) continue;

            let mudouGrupo = false;
            itensGrupo.forEach(item => {
                let insumosItem;
                try { insumosItem = typeof item.insumos_json === 'string' ? JSON.parse(item.insumos_json) : (item.insumos_json || []); } catch (e) { return; }
                if (!Array.isArray(insumosItem) || insumosItem.length === 0) return;

                let mudouItem = false;
                insumosItem.forEach(ins => {
                    const idIns = Number(ins.id_insumo);
                    if (mapaNovosCustos[idIns] !== undefined) {
                        ins.custo_unitario = mapaNovosCustos[idIns];
                        mudouItem = true;
                        mudouGrupo = true;
                    }
                });
                if (mudouItem) {
                    item.insumos_json = JSON.stringify(insumosItem);
                }
            });

            if (mudouGrupo) {
                await client.query("UPDATE grupos_adicionais SET itens = $1 WHERE id = $2", [JSON.stringify(itensGrupo), g.id]);
            }
        }

        await recalcularCustoCombos(client);
        await client.query('COMMIT');
        res.json({ sucesso: true, atualizados: Object.keys(mapaNovosCustos).length });
    } catch (e) {
        if (client) await client.query('ROLLBACK');
        console.error("Erro ao atualizar custos em lote:", e);
        res.status(500).json({ erro: "Erro ao atualizar custos dos insumos." });
    } finally {
        if (client) client.release();
    }
});

// 2. Atualiza o preço de venda dos Produtos selecionados em uma única transação segura
app.put('/api/produtos/precos-lote', async (req, res) => {
    let client;
    try {
        const itens = Array.isArray(req.body.itens) ? req.body.itens : [];
        if (itens.length === 0) return res.status(400).json({ erro: "Nenhum produto selecionado." });

        client = await pool.connect();
        await client.query('BEGIN');
        let atualizados = 0;

        for (let item of itens) {
            const idNum = Number(item.id);
            const precoNum = parseFloat(item.preco);
            if (!idNum || isNaN(precoNum) || precoNum < 0) continue;
            await client.query('UPDATE produtos SET preco = $1 WHERE id = $2', [Number(precoNum.toFixed(2)), idNum]);
            atualizados++;
        }

        await client.query('COMMIT');
        res.json({ sucesso: true, atualizados });
    } catch (e) {
        if (client) await client.query('ROLLBACK');
        console.error("Erro ao atualizar preços dos produtos:", e);
        res.status(500).json({ erro: "Erro ao salvar novos preços dos produtos." });
    } finally {
        if (client) client.release();
    }
});

// 3. Atualiza os preços (Delivery e PDV) dos Adicionais selecionados
app.put('/api/grupos/precos-lote', async (req, res) => {
    let client;
    try {
        const itens = Array.isArray(req.body.itens) ? req.body.itens : [];
        if (itens.length === 0) return res.status(400).json({ erro: "Nenhum adicional selecionado." });

        client = await pool.connect();
        await client.query('BEGIN');

        // Agrupa as alterações por grupo_id para salvar cada grupo uma única vez
        const porGrupo = {};
        itens.forEach(it => {
            const gId = Number(it.grupo_id);
            if (!porGrupo[gId]) porGrupo[gId] = [];
            porGrupo[gId].push(it);
        });

        let atualizados = 0;
        for (let gId of Object.keys(porGrupo)) {
            const resGrupo = await client.query('SELECT itens FROM grupos_adicionais WHERE id = $1', [Number(gId)]);
            if (resGrupo.rows.length === 0) continue;

            let listaItens;
            try { listaItens = typeof resGrupo.rows[0].itens === 'string' ? JSON.parse(resGrupo.rows[0].itens) : (resGrupo.rows[0].itens || []); } catch (e) { continue; }
            if (!Array.isArray(listaItens)) continue;

            porGrupo[gId].forEach(alt => {
                const idx = Number(alt.index);
                if (listaItens[idx]) {
                    const pDel = parseFloat(alt.preco);
                    const pPdv = parseFloat(alt.preco_pdv);
                    if (!isNaN(pDel) && pDel >= 0) listaItens[idx].preco = Number(pDel.toFixed(2));
                    if (!isNaN(pPdv) && pPdv >= 0) listaItens[idx].preco_pdv = Number(pPdv.toFixed(2));
                    atualizados++;
                }
            });

            await client.query('UPDATE grupos_adicionais SET itens = $1 WHERE id = $2', [JSON.stringify(listaItens), Number(gId)]);
        }

        await client.query('COMMIT');
        res.json({ sucesso: true, atualizados });
    } catch (e) {
        if (client) await client.query('ROLLBACK');
        console.error("Erro ao atualizar preços dos adicionais:", e);
        res.status(500).json({ erro: "Erro ao salvar novos preços dos adicionais." });
    } finally {
        if (client) client.release();
    }
});
async function garantirEstruturaProdutos() {
    try {
        await pool.query("ALTER TABLE produtos ADD COLUMN IF NOT EXISTS is_combo BOOLEAN DEFAULT false").catch(()=>null);
        await pool.query("ALTER TABLE produtos ADD COLUMN IF NOT EXISTS combo_itens JSONB DEFAULT '[]'").catch(()=>null);
        await pool.query("ALTER TABLE produtos ADD COLUMN IF NOT EXISTS minimos_grupos JSONB DEFAULT '{}'").catch(()=>null);
        await pool.query("SELECT setval(pg_get_serial_sequence('produtos', 'id'), COALESCE(MAX(id), 1), MAX(id) IS NOT NULL) FROM produtos;").catch(()=>null);

        // Converte automaticamente qualquer coluna antiga do tipo ARRAY para JSONB sem perder dados
        const colsArray = await pool.query(`
            SELECT column_name 
            FROM information_schema.columns 
            WHERE table_name = 'produtos' AND data_type = 'ARRAY'
        `);
        for (let row of colsArray.rows) {
            const col = row.column_name;
            await pool.query(`ALTER TABLE produtos ALTER COLUMN "${col}" DROP DEFAULT`).catch(()=>null);
            await pool.query(`ALTER TABLE produtos ALTER COLUMN "${col}" TYPE JSONB USING COALESCE(to_jsonb("${col}"), '[]'::jsonb)`).catch(()=>null);
            await pool.query(`ALTER TABLE produtos ALTER COLUMN "${col}" SET DEFAULT '[]'::jsonb`).catch(()=>null);
        }
    } catch (e) {
        console.error("Aviso ao verificar estrutura de produtos:", e.message);
    }
}

const normalizarJsonArray = (val) => {
    if (Array.isArray(val)) return JSON.stringify(val);
    if (typeof val === 'string') {
        try {
            const parsed = JSON.parse(val);
            return Array.isArray(parsed) ? JSON.stringify(parsed) : '[]';
        } catch (e) { return '[]'; }
    }
    return '[]';
};

const normalizarJsonObj = (val) => {
    if (val && typeof val === 'object' && !Array.isArray(val)) return JSON.stringify(val);
    if (typeof val === 'string') {
        try {
            const parsed = JSON.parse(val);
            return (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) ? JSON.stringify(parsed) : '{}';
        } catch (e) { return '{}'; }
    }
    return '{}';
};

app.post('/api/produtos', async (req, res) => { 
    try { 
        const p = req.body;
        await garantirEstruturaProdutos();

        const result = await pool.query(`
            INSERT INTO produtos (
                nome, descricao, preco, emoji, categoria, grupos_ids, imagem_url, venda_por_peso, 
                tag, tipo_promocao, valor_promocao, promo_dias, promo_inicio, promo_fim, promo_pdv, 
                categorias_adicionais, controlar_estoque, mostrar_estoque, custo, insumos_json, 
                limites_grupos, pontos_ganhos, pontos_resgate, resgate_dinheiro, is_combo, combo_itens, minimos_grupos
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27) RETURNING *`, 
            [
                p.nome,
                p.descricao || '',
                Number(p.preco) || 0,
                p.emoji || '🍨',
                p.categoria || 'Outros',
                normalizarJsonArray(p.grupos_ids),
                p.imagem_url || '',
                Boolean(p.venda_por_peso),
                p.tag || '',
                p.tipo_promocao || 'nenhuma',
                Number(p.valor_promocao) || 0,
                p.promo_dias || '',
                p.promo_inicio || '',
                p.promo_fim || '',
                Boolean(p.promo_pdv),
                normalizarJsonArray(p.categorias_adicionais),
                Boolean(p.controlar_estoque),
                Boolean(p.mostrar_estoque),
                Number(p.custo) || 0,
                normalizarJsonArray(p.insumos_json),
                normalizarJsonObj(p.limites_grupos),
                parseInt(p.pontos_ganhos) || 0,
                parseInt(p.pontos_resgate) || 0,
                Number(p.resgate_dinheiro) || 0,
                Boolean(p.is_combo),
                normalizarJsonArray(p.combo_itens),
                normalizarJsonObj(p.minimos_grupos)
            ]
        );
        if (Boolean(p.is_combo)) {
            await recalcularCustoCombos(pool);
        }
        res.json({ sucesso: true, produto: result.rows[0] });
    } catch (e) { 
        console.error("Erro ao criar produto:", e);
        res.status(500).json({ erro: "Erro ao criar produto" });
    } 
});

app.put('/api/produtos/:id', async (req, res) => { 
    try { 
        const p = req.body;
        await garantirEstruturaProdutos();
        const controlarEstoque = Boolean(p.controlar_estoque);

        const result = await pool.query(`
            UPDATE produtos SET 
                nome = $1, descricao = $2, preco = $3, emoji = $4, categoria = $5, grupos_ids = $6, 
                imagem_url = $7, venda_por_peso = $8, tag = $9, tipo_promocao = $10, valor_promocao = $11, 
                promo_dias = $12, promo_inicio = $13, promo_fim = $14, promo_pdv = $15, categorias_adicionais = $16, 
                controlar_estoque = $17, mostrar_estoque = $18, custo = $19, insumos_json = $20, 
                limites_grupos = $21, pontos_ganhos = $22, pontos_resgate = $23, resgate_dinheiro = $24,
                is_combo = $25, combo_itens = $26, minimos_grupos = $27,
                estoque = CASE WHEN $17::boolean = false THEN NULL ELSE estoque END
            WHERE id = $28 RETURNING *`, 
            [
                p.nome,
                p.descricao || '',
                Number(p.preco) || 0,
                p.emoji || '🍨',
                p.categoria || 'Outros',
                normalizarJsonArray(p.grupos_ids),
                p.imagem_url || '',
                Boolean(p.venda_por_peso),
                p.tag || '',
                p.tipo_promocao || 'nenhuma',
                Number(p.valor_promocao) || 0,
                p.promo_dias || '',
                p.promo_inicio || '',
                p.promo_fim || '',
                Boolean(p.promo_pdv),
                normalizarJsonArray(p.categorias_adicionais),
                controlarEstoque,
                Boolean(p.mostrar_estoque),
                Number(p.custo) || 0,
                normalizarJsonArray(p.insumos_json),
                normalizarJsonObj(p.limites_grupos),
                parseInt(p.pontos_ganhos) || 0,
                parseInt(p.pontos_resgate) || 0,
                Number(p.resgate_dinheiro) || 0,
                Boolean(p.is_combo),
                normalizarJsonArray(p.combo_itens),
                normalizarJsonObj(p.minimos_grupos),
                req.params.id
            ]
        );
        await recalcularCustoCombos(pool);
        res.json({ sucesso: true, produto: result.rows[0] });
    } catch (e) { 
        console.error("Erro ao atualizar produto:", e);
        res.status(500).json({ erro: "Erro ao atualizar produto" });
    } 
});
app.delete('/api/produtos/:id', async (req, res) => { try { await pool.query('DELETE FROM produtos WHERE id = $1', [req.params.id]); res.json({ sucesso: true }); } catch (e) { res.status(500).json({erro:"Erro"}); }});
app.put('/api/produtos/:id/status', async (req, res) => { try { await pool.query('UPDATE produtos SET ativo = $1 WHERE id = $2', [req.body.ativo, req.params.id]); res.json({ sucesso: true }); } catch (e) { res.status(500).json({erro:"Erro"}); }});
app.get('/api/grupos', async (req, res) => { try { res.json((await pool.query('SELECT * FROM grupos_adicionais ORDER BY id DESC')).rows); } catch (e) { res.status(500).json({erro:"Erro"}); }});
app.post('/api/grupos', async (req, res) => {
    try {
        const tiposValidos = ['complemento', 'sabor_incluso', 'tamanho'];
        const tipoGrupo = tiposValidos.includes(req.body.tipo_grupo) ? req.body.tipo_grupo : 'complemento';
        res.json({
            sucesso: true,
            grupo: (await pool.query(
                'INSERT INTO grupos_adicionais (nome, limite, itens, obrigatorio, tipo_grupo) VALUES ($1, $2, $3, $4, $5) RETURNING *',
                [req.body.nome, req.body.limite, req.body.itens ? JSON.stringify(req.body.itens) : '[]', req.body.obrigatorio || false, tipoGrupo]
            )).rows[0]
        });
    } catch (e) { res.status(500).json({ erro: "Erro" }); }
});

app.put('/api/grupos/:id', async (req, res) => {
    try {
        const tiposValidos = ['complemento', 'sabor_incluso', 'tamanho'];
        const tipoGrupo = tiposValidos.includes(req.body.tipo_grupo) ? req.body.tipo_grupo : null;
        res.json({
            sucesso: true,
            grupo: (await pool.query(
                "UPDATE grupos_adicionais SET nome = $1, limite = $2, itens = $3, obrigatorio = $4, tipo_grupo = COALESCE($5, tipo_grupo, 'complemento') WHERE id = $6 RETURNING *",
                [req.body.nome, req.body.limite, req.body.itens ? JSON.stringify(req.body.itens) : '[]', req.body.obrigatorio || false, tipoGrupo, req.params.id]
            )).rows[0]
        });
    } catch (e) { res.status(500).json({ erro: "Erro" }); }
});
app.delete('/api/grupos/:id', async (req, res) => { try { await pool.query('DELETE FROM grupos_adicionais WHERE id = $1', [req.params.id]); res.json({ sucesso: true }); } catch (e) { res.status(500).json({erro:"Erro"}); }});
app.put('/api/grupos/:id/status', async (req, res) => { try { await pool.query('UPDATE grupos_adicionais SET ativo = $1 WHERE id = $2', [req.body.ativo, req.params.id]); res.json({ sucesso: true }); } catch (e) { res.status(500).json({erro:"Erro"}); }});
app.get('/api/categorias', async (req, res) => {
    try {
        res.json((await pool.query('SELECT * FROM categorias ORDER BY COALESCE(ordem, 9999) ASC, id ASC')).rows);
    } catch (e) {
        res.status(500).json({ erro: "Erro" });
    }
});

app.post('/api/categorias', async (req, res) => {
    try {
        const { nome, ordem, mostrar_cardapio, dias_semana, hora_inicio, hora_fim } = req.body;
        const nomeLimpo = String(nome || '').trim();
        const result = await pool.query(
            'INSERT INTO categorias (nome, ordem, mostrar_cardapio, dias_semana, hora_inicio, hora_fim) VALUES ($1, $2, $3, $4, $5, $6) RETURNING *',
            [nomeLimpo, ordem || 0, mostrar_cardapio !== false, dias_semana || '', hora_inicio || '', hora_fim || '']
        );
        res.json({ sucesso: true, categoria: result.rows[0] });
    } catch (e) {
        res.status(500).json({ erro: "Erro" });
    }
});

app.delete('/api/categorias/:id', async (req, res) => {
    try {
        await pool.query('DELETE FROM categorias WHERE id = $1', [req.params.id]);
        res.json({ sucesso: true });
    } catch (e) {
        res.status(500).json({ erro: "Erro" });
    }
});

app.put('/api/categorias/ordem', async (req, res) => {
    let client;
    try {
        if (!Array.isArray(req.body) || req.body.length === 0) {
            return res.status(400).json({ erro: "Lista de ordem inválida." });
        }
        client = await pool.connect();
        await client.query('BEGIN');
        for (let cat of req.body) {
            await client.query('UPDATE categorias SET ordem = $1 WHERE id = $2', [Number(cat.ordem), Number(cat.id)]);
        }
        await client.query('COMMIT');
        res.json({ sucesso: true });
    } catch (e) {
        if (client) await client.query('ROLLBACK');
        console.error("Erro ao reordenar categorias:", e);
        res.status(500).json({ erro: "Erro ao salvar ordem das categorias" });
    } finally {
        if (client) client.release();
    }
});

app.put('/api/categorias/:id', async (req, res) => {
    try {
        const { nome, mostrar_cardapio, dias_semana, hora_inicio, hora_fim } = req.body;

        // Se a requisição enviar um 'nome', significa que veio do Modal Avançado.
        if (nome !== undefined) {
            const nomeLimpo = String(nome).trim();
            const catAtual = await pool.query('SELECT nome FROM categorias WHERE id = $1', [req.params.id]);
            const nomeAntigo = catAtual.rows[0]?.nome;

            await pool.query(
                'UPDATE categorias SET nome = $1, mostrar_cardapio = $2, dias_semana = $3, hora_inicio = $4, hora_fim = $5 WHERE id = $6',
                [nomeLimpo, mostrar_cardapio !== false, dias_semana || '', hora_inicio || '', hora_fim || '', req.params.id]
            );

            // 🔄 Sincroniza automaticamente o novo nome nos produtos (principal e categorias adicionais)
            if (nomeAntigo && nomeAntigo !== nomeLimpo) {
                await pool.query(
                    'UPDATE produtos SET categoria = $1 WHERE TRIM(categoria) = TRIM($2)',
                    [nomeLimpo, nomeAntigo]
                );

                const prodsExtras = await pool.query("SELECT id, categorias_adicionais FROM produtos WHERE categorias_adicionais IS NOT NULL");
                for (let prod of prodsExtras.rows) {
                    let extras = [];
                    try {
                        extras = typeof prod.categorias_adicionais === 'string'
                            ? JSON.parse(prod.categorias_adicionais)
                            : (prod.categorias_adicionais || []);
                    } catch (e) {}

                    if (Array.isArray(extras) && extras.some(c => String(c).trim() === String(nomeAntigo).trim())) {
                        const novosExtras = extras.map(c => String(c).trim() === String(nomeAntigo).trim() ? nomeLimpo : c);
                        await pool.query(
                            'UPDATE produtos SET categorias_adicionais = $1 WHERE id = $2',
                            [JSON.stringify(novosExtras), prod.id]
                        );
                    }
                }
            }
        } else {
            // Se não enviou 'nome', é só o clique rápido da chavinha de visibilidade.
            await pool.query(
                'UPDATE categorias SET mostrar_cardapio = $1 WHERE id = $2',
                [req.body.mostrar_cardapio !== false, req.params.id]
            );
        }
        res.json({ sucesso: true });
    } catch (e) {
        console.error("Erro ao atualizar categoria:", e);
        res.status(500).json({ erro: "Erro ao atualizar" });
    }
});

app.get('/api/cidades', async (req, res) => { try { res.json((await pool.query('SELECT * FROM cidades ORDER BY nome ASC')).rows); } catch (e) { res.status(500).json({erro:"Erro"}); }});
app.post('/api/cidades', async (req, res) => { try { res.json((await pool.query('INSERT INTO cidades (nome) VALUES ($1) ON CONFLICT (nome) DO NOTHING RETURNING *', [req.body.nome])).rows[0]); } catch (e) { res.status(500).json({erro:"Erro"}); }});
app.delete('/api/cidades/:id', async (req, res) => { try { await pool.query('DELETE FROM cidades WHERE id = $1', [req.params.id]); res.json({ sucesso: true }); } catch (e) { res.status(500).json({erro:"Erro"}); }});
app.get('/api/bairros', async (req, res) => { try { res.json((await pool.query('SELECT * FROM bairros ORDER BY cidade ASC, nome ASC')).rows); } catch (e) { res.status(500).json({erro:"Erro"}); }});
app.post('/api/bairros', async (req, res) => { try { res.json((await pool.query('INSERT INTO bairros (nome, taxa, cidade) VALUES ($1, $2, $3) RETURNING *', [req.body.nome, req.body.taxa, req.body.cidade || 'Quatis'])).rows[0]); } catch (e) { res.status(500).json({erro:"Erro"}); } });
app.delete('/api/bairros/:id', async (req, res) => { try { await pool.query('DELETE FROM bairros WHERE id = $1', [req.params.id]); res.json({ sucesso: true }); } catch (e) { res.status(500).json({erro:"Erro"}); }});
// 👇 NOVO: Rota para editar apenas a taxa de um bairro existente
app.put('/api/bairros/:id', async (req, res) => { 
    try { 
        await pool.query('UPDATE bairros SET taxa = $1 WHERE id = $2', [req.body.taxa, req.params.id]); 
        res.json({ sucesso: true }); 
    } catch (e) { 
        console.error("Erro ao editar taxa do bairro:", e);
        res.status(500).json({erro:"Erro ao editar bairro"}); 
    } 
});
app.get('/api/loja/status', async (req, res) => { try { res.json({ status: (await pool.query("SELECT valor FROM configuracoes WHERE chave = 'status_delivery'")).rows[0]?.valor || 'aberto' }); } catch (e) { res.status(500).json({erro:"Erro"}); }});
app.put('/api/loja/status', async (req, res) => { try { await pool.query("UPDATE configuracoes SET valor = $1 WHERE chave = 'status_delivery'", [req.body.status]); res.json({ sucesso: true }); } catch (e) { res.status(500).json({erro:"Erro"}); }});
// 🛡️ Chaves secretas que NUNCA podem sair ou ser alteradas pela rota pública
const CHAVES_CONFIG_PRIVADAS = ['mp_access_token'];

app.get('/api/configuracoes', async (req, res) => {
    try {
        const configs = {};
        (await pool.query("SELECT * FROM configuracoes")).rows.forEach(r => {
            if (!CHAVES_CONFIG_PRIVADAS.includes(r.chave)) {
                configs[r.chave] = r.valor;
            }
        });
        res.json(configs);
    } catch (e) { res.status(500).json({ erro: "Erro" }); }
});

app.put('/api/configuracoes', verificarToken, async (req, res) => {
    try {
        for (let chave of Object.keys(req.body)) {
            if (CHAVES_CONFIG_PRIVADAS.includes(chave)) continue;
            await pool.query(
                `INSERT INTO configuracoes (chave, valor) VALUES ($1, $2) ON CONFLICT (chave) DO UPDATE SET valor = EXCLUDED.valor`,
                [chave, String(req.body[chave])]
            );
        }
        res.json({ sucesso: true });
    } catch (e) { res.status(500).json({ erro: "Erro" }); }
});

// 🔒 Cofre Exclusivo do Mercado Pago (Exige Crachá de Login)
app.get('/api/configuracoes/pagamentos', verificarToken, async (req, res) => {
    try {
        const r = await pool.query("SELECT valor FROM configuracoes WHERE chave = 'mp_access_token'");
        const tokenAtual = r.rows[0]?.valor || '';
        res.json({
            configurado: tokenAtual.length > 0,
            token_mascarado: tokenAtual ? `${tokenAtual.slice(0, 10)}...${tokenAtual.slice(-4)}` : ''
        });
    } catch (e) { res.status(500).json({ erro: "Erro ao consultar cofre" }); }
});

app.put('/api/configuracoes/pagamentos', verificarToken, async (req, res) => {
    try {
        const token = String(req.body.mp_access_token || '').trim();
        if (!token) return res.status(400).json({ erro: "Token inválido." });
        await pool.query(
            `INSERT INTO configuracoes (chave, valor) VALUES ('mp_access_token', $1) ON CONFLICT (chave) DO UPDATE SET valor = EXCLUDED.valor`,
            [token]
        );
        res.json({ sucesso: true });
    } catch (e) { res.status(500).json({ erro: "Erro ao salvar no cofre" }); }
});

app.get('/api/crm/clientes', verificarToken, async (req, res) => {
    try {
        // 👇 Busca a regra do valor mínimo no banco de dados
        const configMin = await pool.query("SELECT valor FROM configuracoes WHERE chave = 'fidelidade_min_ponto'");
        const minPonto = configMin.rows.length > 0 ? Number(configMin.rows[0].valor) : 0;

        const queryInteligente = `
            WITH vendas_limpas AS (
                SELECT 
                    v.*,
                    regexp_replace(regexp_replace(COALESCE(v.cliente_telefone, ''), '\\D', '', 'g'), '^55(?=\\d{10,11}$)', '') AS tel_chave
                FROM vendas v
                WHERE v.cliente_telefone IS NOT NULL 
                  AND TRIM(v.cliente_telefone) != '' 
                  AND v.status NOT ILIKE '%cancelad%'
                  AND v.status != 'Aguardando Pagamento'
            ),
            cliente_base AS (
                SELECT 
                    tel_chave,
                    MAX(cliente_telefone) AS telefone, 
                    MAX(cliente_nome) AS nome, 
                    COUNT(*) AS total_pedidos, 
                    COUNT(CASE WHEN valor_total >= $1 THEN 1 END) AS pedidos_fidelidade,
                    COUNT(CASE WHEN observacoes ILIKE '%FIDELIDADE_VIP%' OR cupom_usado = 'FIDELIDADE_VIP' THEN 1 END) AS premios_usados,
                    SUM(valor_total) AS total_gasto, 
                    MAX(data_hora) AS ultima_compra
                FROM vendas_limpas 
                WHERE tel_chave != ''
                GROUP BY tel_chave
            ),
            contagem_produtos AS (
                SELECT 
                    v.tel_chave,
                    TRIM(SPLIT_PART(REPLACE(COALESCE(item->>'nome', item->>'produto_nome', item->>'nomeBase', 'Diversos'), 'Delivery: ', ''), '(', 1)) AS nome_produto,
                    COUNT(*) AS total_vezes,
                    ROW_NUMBER() OVER (
                        PARTITION BY v.tel_chave 
                        ORDER BY COUNT(*) DESC, TRIM(SPLIT_PART(REPLACE(COALESCE(item->>'nome', item->>'produto_nome', item->>'nomeBase', 'Diversos'), 'Delivery: ', ''), '(', 1)) ASC
                    ) as rank_favorito
                FROM vendas_limpas v
                CROSS JOIN LATERAL jsonb_array_elements(
                    CASE 
                        WHEN jsonb_typeof(v.itens) = 'string' AND (v.itens#>>'{}') LIKE '[%' THEN (v.itens#>>'{}')::jsonb
                        WHEN jsonb_typeof(v.itens) = 'array' THEN v.itens 
                        ELSE '[]'::jsonb 
                    END
                ) AS item
                WHERE v.tel_chave != ''
                GROUP BY v.tel_chave, TRIM(SPLIT_PART(REPLACE(COALESCE(item->>'nome', item->>'produto_nome', item->>'nomeBase', 'Diversos'), 'Delivery: ', ''), '(', 1))
            ),
            pontos_reais AS (
                SELECT 
                    v.tel_chave,
                    GREATEST(0, COALESCE(SUM(
                        CASE 
                            WHEN COALESCE((item->>'pontosUsados')::int, 0) > 0 OR COALESCE(item->>'nome', '') ILIKE '%[RESGATE]%' 
                            THEN -1 * COALESCE((item->>'pontosUsados')::int, 0) * COALESCE((item->>'quantidade')::int, 1)
                            ELSE COALESCE(NULLIF((item->>'pontosGanhos')::int, 0), p.pontos_ganhos, 0) * COALESCE((item->>'quantidade')::int, 1)
                        END
                    ), 0)) AS saldo_calculado
                FROM vendas_limpas v
                CROSS JOIN LATERAL jsonb_array_elements(
                    CASE 
                        WHEN jsonb_typeof(v.itens) = 'string' AND (v.itens#>>'{}') LIKE '[%' THEN (v.itens#>>'{}')::jsonb
                        WHEN jsonb_typeof(v.itens) = 'array' THEN v.itens 
                        ELSE '[]'::jsonb 
                    END
                ) AS item
                LEFT JOIN produtos p ON p.id = CASE WHEN (item->>'produtoId') ~ '^[0-9]+$' THEN (item->>'produtoId')::int ELSE NULL END
                WHERE v.tel_chave != ''
                GROUP BY v.tel_chave
            )
            SELECT 
                cb.telefone, 
                cb.nome, 
                cb.total_pedidos, 
                cb.pedidos_fidelidade,
                cb.premios_usados,
                cb.total_gasto, 
                cb.ultima_compra,
                COALESCE(cp.nome_produto, 'Diversos') AS produto_favorito,
                COALESCE(pr.saldo_calculado, 0) AS pontos_clube
            FROM cliente_base cb
            LEFT JOIN contagem_produtos cp ON cb.tel_chave = cp.tel_chave AND cp.rank_favorito = 1
            LEFT JOIN pontos_reais pr ON cb.tel_chave = pr.tel_chave
            ORDER BY cb.ultima_compra DESC
        `;
        
        const resultado = await pool.query(queryInteligente, [minPonto]);
        res.json(resultado.rows);
    } catch (erro) { 
        console.error("❌ Erro ao processar dados no CRM:", erro);
        res.status(500).json({ erro: "Erro ao carregar inteligência de clientes." }); 
    }
});

pool.query(`
    CREATE TABLE IF NOT EXISTS integracoes_config (
        id SERIAL PRIMARY KEY, zap_url TEXT, zap_key TEXT, zap_instancia TEXT,
        msg_boas_vindas TEXT, msg_recebido TEXT, msg_aceito TEXT, msg_entrega TEXT, msg_concluido TEXT, msg_balcao TEXT, msg_retirada TEXT,
        rec_carrinho_ativo BOOLEAN DEFAULT false, rec_carrinho_cupom TEXT DEFAULT '', msg_carrinho_abandonado TEXT
    );
`).then(async () => {
    await pool.query('ALTER TABLE integracoes_config ADD COLUMN IF NOT EXISTS msg_recebido TEXT');
    await pool.query('ALTER TABLE integracoes_config ADD COLUMN IF NOT EXISTS msg_balcao TEXT');
    await pool.query('ALTER TABLE integracoes_config ADD COLUMN IF NOT EXISTS msg_retirada TEXT');
    // 🛒 NOVO: Campos de controle da Recuperação de Carrinho Abandonado
    await pool.query('ALTER TABLE integracoes_config ADD COLUMN IF NOT EXISTS rec_carrinho_ativo BOOLEAN DEFAULT false');
    await pool.query("ALTER TABLE integracoes_config ADD COLUMN IF NOT EXISTS rec_carrinho_cupom TEXT DEFAULT ''");
    await pool.query('ALTER TABLE integracoes_config ADD COLUMN IF NOT EXISTS msg_carrinho_abandonado TEXT');

    // 🛒 NOVA TABELA: Só registra carrinhos montados a partir desta atualização
    await pool.query(`
        CREATE TABLE IF NOT EXISTS carrinhos_abandonados (
            id SERIAL PRIMARY KEY,
            telefone VARCHAR(20) NOT NULL,
            cliente_nome VARCHAR(100),
            itens JSONB DEFAULT '[]',
            valor_total DECIMAL(10,2) DEFAULT 0,
            status VARCHAR(30) DEFAULT 'ativo',
            criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            atualizado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            enviado_em TIMESTAMP DEFAULT NULL
        );
    `);

    if ((await pool.query('SELECT * FROM integracoes_config')).rowCount === 0) await pool.query('INSERT INTO integracoes_config (zap_instancia) VALUES ($1)', ['IcesoftBot']);
}).catch(console.error);

const COLUNAS_INTEGRACOES_PERMITIDAS = [
    'zap_url', 'zap_key', 'zap_instancia',
    'msg_boas_vindas', 'msg_recebido', 'msg_aceito',
    'msg_entrega', 'msg_concluido', 'msg_balcao', 'msg_retirada',
    'rec_carrinho_ativo', 'rec_carrinho_cupom', 'msg_carrinho_abandonado'
];

app.get('/api/integracoes', verificarToken, async (req, res) => {
    try {
        res.json((await pool.query('SELECT * FROM integracoes_config LIMIT 1')).rows[0] || {});
    } catch (e) { res.status(500).json({ erro: "Erro" }); }
});

app.put('/api/integracoes', verificarToken, async (req, res) => {
    try {
        const dados = req.body || {};
        const chavesSeguras = Object.keys(dados).filter(c => COLUNAS_INTEGRACOES_PERMITIDAS.includes(c));
        if (chavesSeguras.length === 0) return res.json({ sucesso: true });

        if ((await pool.query('SELECT * FROM integracoes_config')).rowCount === 0) {
            await pool.query('INSERT INTO integracoes_config (zap_instancia) VALUES ($1)', ['IcesoftBot']);
        }

        const querySet = chavesSeguras.map((chave, index) => `${chave} = $${index + 1}`).join(', ');
        const valores = chavesSeguras.map(chave => dados[chave]);
        await pool.query(`UPDATE integracoes_config SET ${querySet}`, valores);
        res.json({ sucesso: true });
    } catch (e) { res.status(500).json({ erro: "Erro" }); }
});

// ==========================================
// 🤖 ROTAS DE INTEGRAÇÃO DO WHATSAPP (BLINDADAS)
// ==========================================
app.get('/api/whatsapp/qrcode', verificarToken, async (req, res) => {
    try {
        const config = (await pool.query('SELECT * FROM integracoes_config LIMIT 1')).rows[0];
        if (!config || !config.zap_url || !config.zap_key || !config.zap_instancia) return res.status(400).json({ erro: "Configuração ausente" });

        const url = config.zap_url.trim().replace(/\/$/, ""); 
        const key = config.zap_key.trim();
        const instanciaURL = encodeURIComponent(config.zap_instancia.trim());
        const headers = { 'apikey': key, 'Content-Type': 'application/json' };

        const resStatus = await fetch(`${url}/instance/connectionState/${instanciaURL}`, { headers });
        
        let isConnected = false;
        let qrCodeBase64 = null;
        let msgRetorno = null;

        if (resStatus.status === 404) {
            const resCreate = await fetch(`${url}/instance/create`, {
                method: 'POST', headers: headers,
                body: JSON.stringify({
                    instanceName: config.zap_instancia.trim(),
                    qrcode: true, integration: "WHATSAPP-BAILEYS",
                    reject_call: true, groupsIgnore: true, readMessages: false, readStatus: false, syncFullHistory: false   
                })
            });
            const dataCreate = await resCreate.json();
            qrCodeBase64 = dataCreate.qrcode?.base64 || dataCreate.base64;
        } else if (!resStatus.ok) {
            return res.status(400).json({ erro: "A Evolution API recusou a conexão." });
        } else {
            const dataStatus = await resStatus.json();
            const estado = dataStatus.instance?.state || dataStatus.state;
            if (estado === 'open') {
                isConnected = true;
                msgRetorno = 'O WhatsApp já está conectado!';
            }
        }
        
        // 👇 NOVO: FORÇANDO A EVOLUTION API A IGNORAR GRUPOS NO NÍVEL DO SISTEMA
        try {
            await fetch(`${url}/settings/set/${instanciaURL}`, {
                method: 'POST', headers: headers,
                body: JSON.stringify({ reject_call: true, groups_ignore: true, read_messages: false, read_status: false })
            });
            console.log("🤫 Evolution API configurada para silenciar Grupos no motor!");
        } catch(es) { console.error("Erro config grupos", es); }

        // 👇 CONFIGURANDO O WEBHOOK (RODA MESMO SE JÁ CONECTADO)
        try {
            const webhookUrl = "https://icesoft-sistema-icesoft-api-v2.tm3i9u.easypanel.host/api/whatsapp/webhook";
            await fetch(`${url}/webhook/set/${instanciaURL}`, {
                method: 'POST', headers: headers,
                body: JSON.stringify({ url: webhookUrl, webhookByEvents: false, webhookBase64: false, events: ["MESSAGES_UPSERT"] })
            });
            console.log("🔗 Webhook do WhatsApp configurado com sucesso!");
        } catch(ew) { console.error("Erro webhook", ew); }
        
        if (isConnected) return res.json({ status: 'CONECTADO', mensagem: msgRetorno });
        if (qrCodeBase64) return res.json({ status: 'QRCODE', qrcode: qrCodeBase64 });

        const resQr = await fetch(`${url}/instance/connect/${instanciaURL}`, { headers });
        const dataQr = await resQr.json();
        const qrFinal = dataQr.base64 || dataQr.qrcode?.base64;

        if (qrFinal) return res.json({ status: 'QRCODE', qrcode: qrFinal });
        return res.json({ status: 'AGUARDANDO', mensagem: 'Aguarde 5 segundos...' });

    } catch (e) {
        console.error("❌ Erro fatal na API do Zap:", e);
        res.status(500).json({ erro: "Falha de rede." });
    }
});

app.post('/api/pagamento/pix', async (req, res) => {
    try {
        const mpToken = (await pool.query("SELECT valor FROM configuracoes WHERE chave = 'mp_access_token'")).rows[0]?.valor;
        if (!mpToken) return res.status(400).json({ erro: "Mercado Pago não configurado." });

        const vendaId = parseInt(req.body.venda_id, 10);
        if (!vendaId) return res.status(400).json({ erro: "Pedido não identificado para gerar o Pix." });

        const vendaQuery = await pool.query(
            "SELECT id, valor_total, forma_pagamento, pagamentos_detalhes, status, cliente_nome, itens FROM vendas WHERE id = $1 LIMIT 1",
            [vendaId]
        );
        const venda = vendaQuery.rows[0];
        if (!venda) return res.status(404).json({ erro: "Pedido não encontrado." });
        if (venda.status !== 'Aguardando Pagamento') {
            return res.status(400).json({ erro: "Este pedido não está aguardando pagamento Pix." });
        }

        // 🛡️ FONTE ÚNICA DA VERDADE: O valor do Pix sempre sai direto do pedido oficial no banco
        let valorFinal = Number(venda.valor_total) || 0;
        const ehDividido = String(venda.forma_pagamento || '').includes('+');
        if (ehDividido && venda.pagamentos_detalhes) {
            const pd = typeof venda.pagamentos_detalhes === 'string'
                ? JSON.parse(venda.pagamentos_detalhes)
                : venda.pagamentos_detalhes;
            if (Number(pd.pix) > 0) valorFinal = Number(pd.pix);
        }
        valorFinal = Number(valorFinal.toFixed(2));
        if (valorFinal <= 0) return res.status(400).json({ erro: "Valor inválido para Pix." });

        // 🛡️ Prevenção 1: Sanitização do Nome (Remove emojis e caracteres estranhos)
        const nomeBase = venda.cliente_nome || req.body.cliente_nome || "Cliente";
        let nomeLimpo = String(nomeBase).trim().replace(/[^a-zA-ZÀ-ÿ\s]/g, '');
        if (nomeLimpo.length < 2) nomeLimpo = "Cliente Icesoft";

        // 🛡️ Prevenção 2: E-mail Dinâmico para fugir do Anti-Spam
        const emailDinamico = `pedido.${Date.now()}@icesoft.com.br`;

        // 🛡️ Prevenção 3: Chave de segurança amarrada ao pedido
        const chaveSeguranca = `ICE-${venda.id}-${Date.now()}`;

        const mpResponse = await fetch('https://api.mercadopago.com/v1/payments', {
            method: 'POST',
            headers: { 
                'Authorization': `Bearer ${mpToken}`, 
                'X-Idempotency-Key': chaveSeguranca, 
                'Content-Type': 'application/json' 
            },
            body: JSON.stringify({ 
                transaction_amount: valorFinal, 
                description: `Pedido Icesoft Delivery #${venda.id}`,
                external_reference: String(venda.id),
                payment_method_id: "pix", 
                payer: { 
                    email: emailDinamico, 
                    first_name: nomeLimpo 
                } 
            })
        });
        
        const data = await mpResponse.json();
        
        if (data.error || !data.point_of_interaction) {
            console.error("⚠️ Recusa do Mercado Pago:", data);
            // Cancela o pedido recém-criado e devolve o estoque caso o Mercado Pago recuse
            await pool.query("UPDATE vendas SET status = 'Cancelada (Falha ao Gerar Pix)' WHERE id = $1 AND status = 'Aguardando Pagamento'", [venda.id]);
            try {
                let itensComprados = typeof venda.itens === 'string' ? JSON.parse(venda.itens) : (venda.itens || []);
                let mapDevInsumos = {};
                itensComprados.forEach(item => {
                    let qtdP = Number(item.quantidade) || 1;
                    if (Array.isArray(item.insumos)) {
                        item.insumos.forEach(ins => {
                            if (ins.id_insumo) mapDevInsumos[ins.id_insumo] = (mapDevInsumos[ins.id_insumo] || 0) + (Number(ins.qtd) * qtdP);
                        });
                    }
                });
                for (let idIns in mapDevInsumos) {
                    await pool.query("UPDATE insumos SET estoque = estoque + $1 WHERE id = $2", [mapDevInsumos[idIns], idIns]);
                }
                for (let item of itensComprados) {
                    if (item.produtoId) {
                        await pool.query("UPDATE produtos SET estoque = estoque + $1, ativo = true WHERE id = $2 AND controlar_estoque = true AND estoque IS NOT NULL", [Number(item.quantidade) || 1, item.produtoId]);
                    }
                }
            } catch (errDev) {}
            return res.status(500).json({ erro: "Falha ao gerar o Pix no Mercado Pago." });
        }

        // 🔗 Vincula o ID da transação do Mercado Pago direto no pedido oficial
        await pool.query("UPDATE vendas SET transacao_id = $1 WHERE id = $2", [String(data.id), venda.id]);
        
        res.json({ 
            sucesso: true, 
            transacao_id: data.id,
            valor_cobrado: valorFinal,
            qr_code_base64: data.point_of_interaction.transaction_data.qr_code_base64, 
            qr_code_copia_cola: data.point_of_interaction.transaction_data.qr_code 
        });
    } catch (e) { 
        console.error("Erro API Pix:", e);
        res.status(500).json({ erro: "Erro interno no servidor." }); 
    }
});

async function aprovarPedidoPixNoSistema(transacaoId, origemConfirmacao, valorPagoMP = null) {
    // 🛡️ ANTIFRAUDE PIX: Confere se o valor realmente pago no Mercado Pago bate com o pedido oficial
    if (valorPagoMP !== null) {
        const checkVenda = await pool.query(
            "SELECT id, valor_total, forma_pagamento, pagamentos_detalhes FROM vendas WHERE transacao_id = $1 LIMIT 1",
            [transacaoId.toString()]
        );
        const vCheck = checkVenda.rows[0];
        if (vCheck) {
            let esperadoPix = Number(vCheck.valor_total) || 0;
            const ehDividido = String(vCheck.forma_pagamento || '').includes('+');
            if (ehDividido && vCheck.pagamentos_detalhes) {
                const pd = typeof vCheck.pagamentos_detalhes === 'string' ? JSON.parse(vCheck.pagamentos_detalhes) : vCheck.pagamentos_detalhes;
                if (Number(pd.pix) > 0) esperadoPix = Number(pd.pix);
            }
            if (Math.abs(Number(valorPagoMP) - esperadoPix) > 0.05) {
                console.error(`🚨 ALERTA DIVERGÊNCIA PIX (${transacaoId}): Pago R$ ${valorPagoMP}, mas o pedido exige R$ ${esperadoPix}! Bloqueado.`);
                return false;
            }
        }
    }

    const resultado = await pool.query(
        "UPDATE vendas SET status = 'Pendente Delivery' WHERE transacao_id = $1 AND status NOT IN ('Pendente Delivery', 'A Preparar', 'Saiu p/ Entrega', 'Pronto para Retirada', 'Entregue', 'Concluída', 'Cancelado') RETURNING id, numero_diario, cliente_nome, cliente_telefone", 
        [transacaoId.toString()]
    );

    if (resultado.rows.length > 0) {
        const pedido = resultado.rows[0];
        console.log(`✅ Pagamento Pix ${transacaoId} APROVADO (${origemConfirmacao})! Disparando Pedido #${pedido.numero_diario || pedido.id} no Kanban.`);

        // 🛒 Marca o carrinho como convertido assim que o Pix é confirmado
        if (pedido.cliente_telefone) {
            const telLimpoPix = String(pedido.cliente_telefone).replace(/\D/g, '').replace(/^55(?=\d{10,11}$)/, '');
            if (telLimpoPix) {
                await pool.query(
                    "UPDATE carrinhos_abandonados SET status = 'convertido', atualizado_em = CURRENT_TIMESTAMP WHERE telefone = $1 AND status = 'ativo'",
                    [telLimpoPix]
                ).catch(() => null);
            }
        }
        
        // 1. Toca a campainha e joga na tela do Kanban
        io.emit('novo_pedido_kanban', { 
            id: pedido.numero_diario || pedido.id, 
            cliente: pedido.cliente_nome, 
            status: 'Pendente Delivery',
            tocar_som: true
        });

        // 2. Avisa o cliente no WhatsApp que o Pix foi confirmado e o pedido recebido!
        if (pedido.cliente_telefone && pedido.cliente_telefone.trim() !== '') {
            try {
                const config = (await pool.query('SELECT * FROM integracoes_config LIMIT 1')).rows[0];
                const tempoQuery = await pool.query("SELECT valor FROM configuracoes WHERE chave = 'tempo_entrega'");
                const tempoEstimado = tempoQuery.rows.length > 0 ? tempoQuery.rows[0].valor : '45';

                if (config && config.zap_url && config.zap_key && config.zap_instancia && config.msg_recebido && config.msg_recebido.trim() !== '') {
                    const primeiroNome = pedido.cliente_nome ? pedido.cliente_nome.split(' ')[0] : 'Cliente';
                    const textoPronto = config.msg_recebido
                        .replace(/{nome}/g, primeiroNome)
                        .replace(/{pedido}/g, pedido.numero_diario || pedido.id)
                        .replace(/{tempo}/g, tempoEstimado);

                    const telefoneLimpo = "55" + pedido.cliente_telefone.replace(/\D/g, '');
                    const urlZap = config.zap_url.trim().replace(/\/$/, "");
                    const instanciaURL = encodeURIComponent(config.zap_instancia.trim());

                    fetch(`${urlZap}/message/sendText/${instanciaURL}`, {
                        method: 'POST',
                        headers: { 'apikey': config.zap_key.trim(), 'Content-Type': 'application/json' },
                        body: JSON.stringify({ number: telefoneLimpo, text: textoPronto })
                    }).catch(err => console.log("⚠️ Erro ao enviar msg Pix recebido:", err.message));
                }
            } catch (errZap) {}
        }
    } else {
        const checkExistencia = await pool.query("SELECT id, numero_diario, status FROM vendas WHERE transacao_id = $1", [transacaoId.toString()]);
        if (checkExistencia.rows.length > 0) {
            console.log(`ℹ️ Pix ${transacaoId} (${origemConfirmacao}): Pedido #${checkExistencia.rows[0].numero_diario} já estava com status '${checkExistencia.rows[0].status}'.`);
        } else {
            console.log(`⚠️ ALERTA PIX ${transacaoId}: Pagamento aprovado no Mercado Pago, mas nenhum pedido com esse transacao_id foi encontrado no banco!`);
        }
    }
}

app.post('/api/pagamento/webhook', async (req, res) => {
    res.status(200).send("OK");
    try {
        if (req.body.type === 'payment') {
            const pagamentoId = req.body.data.id;
            const mpToken = (await pool.query("SELECT valor FROM configuracoes WHERE chave = 'mp_access_token'")).rows[0]?.valor;
            const pgtoInfo = await (await fetch(`https://api.mercadopago.com/v1/payments/${pagamentoId}`, { headers: { 'Authorization': `Bearer ${mpToken}` } })).json();
            if (pgtoInfo.status === 'approved') {
                await aprovarPedidoPixNoSistema(pagamentoId, 'Webhook', pgtoInfo.transaction_amount);
            }
        }
    } catch (e) {
        console.error("Erro no processamento do Webhook Pix:", e);
    }
});

app.get('/api/pagamento/pix/:id/status', async (req, res) => {
    try {
        const mpToken = (await pool.query("SELECT valor FROM configuracoes WHERE chave = 'mp_access_token'")).rows[0]?.valor;
        const pgtoInfo = await (await fetch(`https://api.mercadopago.com/v1/payments/${req.params.id}`, { headers: { 'Authorization': `Bearer ${mpToken}` } })).json();
        if (pgtoInfo.status === 'approved') {
            const aprovado = await aprovarPedidoPixNoSistema(req.params.id, 'Tela do Cliente', pgtoInfo.transaction_amount);
            if (aprovado === false) {
                return res.status(400).json({ pago: false, erro: "Valor do Pix diverge do pedido." });
            }
            res.json({ pago: true });
        } else res.json({ pago: false });
    } catch (e) { res.status(500).json({ erro: "Erro" }); }
});

app.post('/api/funil', async (req, res) => {
    try {
        if (!req.body.evento) return res.status(400).json({ erro: "Sem evento" });
        await pool.query("INSERT INTO funil_eventos (evento, produto_nome, sessao_id) VALUES ($1, $2, $3)", [req.body.evento, req.body.produto_nome || null, req.body.sessao_id || null]);
        res.status(201).json({ sucesso: true });
    } catch (e) { res.status(500).json({ erro: "Erro" }); }
});

// ==========================================
// 🎧 WEBHOOK: OUVINDO E RESPONDENDO (MENSAGEM DE BOAS VINDAS BLINDADA)
// ==========================================
const conversasAtivas = new Map();

app.post('/api/whatsapp/webhook', async (req, res) => {
    // ⚠️ Importante: O webhook precisa de uma resposta rápida 200 OK para não travar a Evolution API
    res.status(200).send('OK');
    
    try {
        const payload = req.body;
        
        // 1. Verifica se o evento é de mensagem recebida
        if (!payload.event || payload.event.toUpperCase() !== 'MESSAGES_UPSERT') return;
        
        // 2. A Evolution manda dados como Array ou Objeto
        let msgData = Array.isArray(payload.data) ? payload.data[0] : payload.data;
        
        if (!msgData || !msgData.key) return; 
        
        // 3. Ignorar mensagens que a própria loja enviou
        if (msgData.key.fromMe) return; 

        const remoteJid = msgData.key.remoteJid;
        
        // 4. Ignorar Grupos e Status (Silencioso)
        if (!remoteJid || remoteJid.includes('@g.us') || remoteJid === 'status@broadcast') return;

        // 5. 🛑 O FILTRO DE TEXTO: Garantir que a pessoa mandou um texto real
        const mensagemConteudo = msgData.message;
        if (!mensagemConteudo) return; 
        
        // Verifica se existe texto normal ou texto respondendo outra mensagem
        let textoEncontrado = '';
        if (mensagemConteudo.conversation) {
            textoEncontrado = mensagemConteudo.conversation;
        } else if (mensagemConteudo.extendedTextMessage && mensagemConteudo.extendedTextMessage.text) {
            textoEncontrado = mensagemConteudo.extendedTextMessage.text;
        } else if (mensagemConteudo.ephemeralMessage && mensagemConteudo.ephemeralMessage.message && mensagemConteudo.ephemeralMessage.message.extendedTextMessage) {
            textoEncontrado = mensagemConteudo.ephemeralMessage.message.extendedTextMessage.text;
        }

        if (!textoEncontrado || textoEncontrado.trim() === '') {
             console.log(`🙈 Robô ignorou um áudio/figurinha/imagem de: ${remoteJid}`);
             return; 
        }

        console.log(`💬 WEBHOOK RECEBEU TEXTO DE: ${remoteJid}`);

        const agora = Date.now();
        const ultimaMensagem = conversasAtivas.get(remoteJid) || 0;
        
        // 6. 🛡️ TRAVA ANTI-SPAM (2 Horas)
        if (agora - ultimaMensagem < 2 * 60 * 60 * 1000) {
            console.log(`⏳ Cliente ${remoteJid} já recebeu saudação há pouco tempo. Silenciando robô.`);
            conversasAtivas.set(remoteJid, agora); 
            return; 
        }

        conversasAtivas.set(remoteJid, agora);

        // 7. Busca os textos salvos no banco
        const configQuery = await pool.query('SELECT * FROM integracoes_config LIMIT 1');
        const config = configQuery.rows[0];

        if (config && config.msg_boas_vindas && config.msg_boas_vindas.trim() !== '') {
            const nomeCliente = msgData.pushName || 'Cliente';
            const textoResposta = config.msg_boas_vindas.replace(/{nome}/g, nomeCliente);

            const url = config.zap_url.trim().replace(/\/$/, "");
            const instanciaURL = encodeURIComponent(config.zap_instancia.trim());

            console.log(`✅ Robô ativado! Enviando saudação para ${nomeCliente} (${remoteJid})...`);

            setTimeout(() => {
                fetch(`${url}/message/sendText/${instanciaURL}`, {
                    method: 'POST',
                    headers: { 'apikey': config.zap_key.trim(), 'Content-Type': 'application/json' },
                    body: JSON.stringify({ number: remoteJid, text: textoResposta })
                })
                .then(r => r.json())
                .then(resultado => {
                    if (resultado.key) console.log(`🚀 Saudação enviada com sucesso para ${nomeCliente}!`);
                    else console.log(`⚠️ Resultado estranho do envio:`, resultado);
                })
                .catch(err => console.error("⚠️ Falha de conexão ao enviar saudação:", err.message));
            }, 2000);
        } else {
            console.log("⚠️ O robô quis responder, mas a msg de Boas-Vindas está vazia no painel.");
        }
    } catch (e) {
        console.error("❌ Erro grave no Webhook do WhatsApp:", e);
    }
});

// ==========================================
// 🚀 ROTA: DISPARO MANUAL DE MARKETING (CRM)
// ==========================================
app.post('/api/whatsapp/disparo-manual', verificarToken, async (req, res) => {
    try {
        const { telefone, mensagem } = req.body;
        if (!telefone || !mensagem) return res.status(400).json({ erro: "Telefone e mensagem são obrigatórios." });

        const configQuery = await pool.query('SELECT * FROM integracoes_config LIMIT 1');
        const config = configQuery.rows[0];

        if (!config || !config.zap_url || !config.zap_key || !config.zap_instancia) {
            return res.status(400).json({ erro: "WhatsApp não configurado no sistema." });
        }

        // Limpa o número e prepara para a Evolution API
        const telefoneLimpo = "55" + String(telefone).replace(/\D/g, '');
        const url = config.zap_url.trim().replace(/\/$/, "");
        const instanciaURL = encodeURIComponent(config.zap_instancia.trim());

        // Dispara a mensagem
        const response = await fetch(`${url}/message/sendText/${instanciaURL}`, {
            method: 'POST',
            headers: { 'apikey': config.zap_key.trim(), 'Content-Type': 'application/json' },
            body: JSON.stringify({ number: telefoneLimpo, text: mensagem })
        });

        if (!response.ok) throw new Error("A Evolution API recusou o envio.");

        res.json({ sucesso: true });
    } catch (erro) {
        console.error("❌ Erro no disparo manual:", erro);
        res.status(500).json({ erro: "Falha de rede ao tentar enviar a mensagem." });
    }
});

// ==========================================
// 🏦 MÓDULO FINANCEIRO: ROTAS DA API (AUTOMATIZADO - V0.2)
// ==========================================
// 🔒 Tranca geral: exige crachá válido em TODAS as rotas do módulo financeiro
app.use('/api/financeiro', verificarToken);

// 1. Resumo Inteligente (Cards do Dashboard Financeiro com Vendas Automáticas)
app.get('/api/financeiro/resumo', verificarToken, async (req, res) => {
    try {
        // 👇 CORREÇÃO: "Até o último dia do mês atual" (Engloba o mês todo + tudo que está atrasado!)
        const pagarQuery = await pool.query(`
            SELECT COALESCE(SUM(l.valor), 0) as total 
            FROM fin_lancamentos l
            LEFT JOIN fin_categorias c ON l.categoria_id = c.id
            WHERE l.tipo = 'Despesa' AND l.status = 'Pendente' 
            AND (c.dre_ref IS NULL OR c.dre_ref != 'movimentacao_interna')
            AND l.data_vencimento <= (date_trunc('month', CURRENT_DATE) + interval '1 month - 1 day')
        `);

        const receberQuery = await pool.query(`
            SELECT COALESCE(SUM(l.valor), 0) as total 
            FROM fin_lancamentos l
            LEFT JOIN fin_categorias c ON l.categoria_id = c.id
            WHERE l.tipo = 'Receita' AND l.status = 'Pendente'
            AND (c.dre_ref IS NULL OR c.dre_ref != 'movimentacao_interna')
            AND l.data_vencimento <= (date_trunc('month', CURRENT_DATE) + interval '1 month - 1 day')
        `);

        // 📅 DATA DE CORTE FINANCEIRO: Respeita o início do novo ciclo (ex: 2027-01-01) sem apagar o histórico de clientes do CRM
        const configCorte = await pool.query("SELECT valor FROM configuracoes WHERE chave = 'fin_data_corte'");
        const dataCorte = configCorte.rows[0]?.valor || '2020-01-01';

        const entradasQuery = await pool.query(`SELECT COALESCE(SUM(l.valor), 0) as total FROM fin_lancamentos l LEFT JOIN fin_categorias c ON l.categoria_id = c.id WHERE l.tipo = 'Receita' AND l.status = 'Pago' AND (c.dre_ref IS NULL OR c.dre_ref != 'movimentacao_interna') AND l.data_vencimento >= $1`, [dataCorte]);
        const saidasQuery = await pool.query(`SELECT COALESCE(SUM(l.valor), 0) as total FROM fin_lancamentos l LEFT JOIN fin_categorias c ON l.categoria_id = c.id WHERE l.tipo = 'Despesa' AND l.status = 'Pago' AND (c.dre_ref IS NULL OR c.dre_ref != 'movimentacao_interna') AND l.data_vencimento >= $1`, [dataCorte]);
        
        const vendasTotalQuery = await pool.query(`SELECT COALESCE(SUM(valor_total), 0) as total FROM vendas WHERE status NOT ILIKE '%cancelad%' AND status != 'Aguardando Pagamento' AND (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo')::date >= $1`, [dataCorte]);

        const faturamentoTotalPDV = parseFloat(vendasTotalQuery.rows[0].total);
        const saldoGeralSistemico = parseFloat(entradasQuery.rows[0].total) - parseFloat(saidasQuery.rows[0].total) + faturamentoTotalPDV;

        res.json({
            pagar: parseFloat(pagarQuery.rows[0].total),
            receber: parseFloat(receberQuery.rows[0].total),
            saldo: saldoGeralSistemico
        });
    } catch (e) {
        console.error("Erro no resumo financeiro:", e);
        res.status(500).json({ erro: "Erro ao carregar resumo financeiro" });
    }
});

// 2. Criar um Novo Lançamento (Único, Parcelado ou Recorrente)
app.post('/api/financeiro/lancamentos', async (req, res) => {
    try {
        // 🛡️ Prepara o banco de dados para a nova inteligência de repetição
        await pool.query("ALTER TABLE fin_lancamentos ADD COLUMN IF NOT EXISTS grupo_recorrencia VARCHAR(100)");

        const { descricao, valor, data_vencimento, status, tipo, categoria_id, conta_id, recorrencia_tipo, qtd_meses } = req.body;
        
        const tipoRec = recorrencia_tipo || 'unico';
        const qtd = (tipoRec !== 'unico') ? (parseInt(qtd_meses) || 1) : 1;
        
        // 🧠 O DNA DA FAMÍLIA: Cria um código único se a conta for repetida
        const grupoRec = (tipoRec !== 'unico') ? 'REC-' + Date.now() : null; 
        
        const promessas = [];
        const [ano, mes, dia] = data_vencimento.split('-');
        const dataBase = new Date(ano, mes - 1, dia);

        for (let i = 0; i < qtd; i++) {
            let descFinal = descricao;
            let statusFinal = (i === 0) ? (status || 'Pendente') : 'Pendente'; 

            if (tipoRec === 'parcelado') {
                descFinal = `${descricao} (${i + 1}/${qtd})`;
            }

            const novaData = new Date(dataBase.getFullYear(), dataBase.getMonth() + i, dataBase.getDate());
            const dataStr = `${novaData.getFullYear()}-${String(novaData.getMonth() + 1).padStart(2, '0')}-${String(novaData.getDate()).padStart(2, '0')}`;

            promessas.push(
                pool.query(`
                    INSERT INTO fin_lancamentos (descricao, valor, data_vencimento, status, tipo, categoria_id, conta_id, recorrente, grupo_recorrencia)
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING *
                `, [descFinal, valor, dataStr, statusFinal, tipo, categoria_id || null, conta_id || null, tipoRec !== 'unico', grupoRec])
            );
        }
        
        await Promise.all(promessas);
        res.status(201).json({ sucesso: true });
    } catch (e) {
        res.status(500).json({ erro: "Erro ao criar lançamento" });
    }
});

// 3. Buscar Lançamentos com Filtros Inteligentes (Data, Banco, Categoria, Busca e CARDS)
app.get('/api/financeiro/lancamentos', async (req, res) => {
    try {
        const { banco_id, categoria_id, data_inicio, data_fim, busca, filtro_card } = req.query;
        
        let query = `SELECT * FROM fin_lancamentos WHERE 1=1`;
        let params = [];
        let paramCount = 1;

        if (banco_id) { query += ` AND conta_id = $${paramCount}`; params.push(banco_id); paramCount++; }
        
        // 👇 NOVO: A inteligência do filtro por Plano de Contas
        if (categoria_id) { query += ` AND categoria_id = $${paramCount}`; params.push(categoria_id); paramCount++; }
        
        if (data_inicio) { query += ` AND data_vencimento >= $${paramCount}`; params.push(data_inicio); paramCount++; }
        if (data_fim) { query += ` AND data_vencimento <= $${paramCount}`; params.push(data_fim); paramCount++; }
        if (busca) { query += ` AND descricao ILIKE $${paramCount}`; params.push(`%${busca}%`); paramCount++; }

        // Filtragem pesada de status 
        if (filtro_card === 'pagar') {
            query += ` AND tipo = 'Despesa' AND status = 'Pendente'`;
        } else if (filtro_card === 'receber') {
            query += ` AND tipo = 'Receita' AND status = 'Pendente'`;
        }

        query += ` ORDER BY data_vencimento DESC LIMIT 200`;
        
        const lista = await pool.query(query, params);
        res.json(lista.rows);
    } catch (e) {
        console.error("Erro ao buscar lançamentos:", e);
        res.status(500).json({ erro: "Erro ao buscar lançamentos" });
    }
});

// 3.5 Atualizar/Editar um Lançamento (AGORA COM SUPORTE A CONTAS ANTIGAS ÓRFÃS)
app.put('/api/financeiro/lancamentos/:id', async (req, res) => {
    try {
        const { descricao, valor, data_vencimento, status, tipo, categoria_id, conta_id, aplicar_futuros } = req.body;
        
        const itemAtual = (await pool.query('SELECT * FROM fin_lancamentos WHERE id = $1', [req.params.id])).rows[0];

        // Se o usuário clicou em SIM para atualizar futuros:
        if (aplicar_futuros && itemAtual && itemAtual.recorrente) {
            
            if (itemAtual.grupo_recorrencia) {
                // 1A. CONTAS NOVAS: Acha pelo DNA exato
                await pool.query(`
                    UPDATE fin_lancamentos 
                    SET valor = $1, categoria_id = $2, conta_id = $3
                    WHERE grupo_recorrencia = $4 AND data_vencimento >= $5
                `, [valor, categoria_id || null, conta_id || null, itemAtual.grupo_recorrencia, itemAtual.data_vencimento]);
            } else {
                // 1B. CONTAS ANTIGAS (Plano B): Acha contas órfãs ignorando numerações do tipo "(1/12)"
                const descBase = itemAtual.descricao.replace(/\s\(\d+\/\d+\)$/, ''); 
                await pool.query(`
                    UPDATE fin_lancamentos 
                    SET valor = $1, categoria_id = $2, conta_id = $3
                    WHERE descricao LIKE $4 AND valor = $5 AND data_vencimento >= $6 AND recorrente = true
                `, [valor, categoria_id || null, conta_id || null, descBase + '%', itemAtual.valor, itemAtual.data_vencimento]);
            }
            
            // 2. Garante que o status/descrição seja atualizado apenas no item clicado
            await pool.query(`
                UPDATE fin_lancamentos 
                SET descricao = $1, data_vencimento = $2, status = $3, tipo = $4
                WHERE id = $5
            `, [descricao, data_vencimento, status, tipo, req.params.id]);
            
        } else {
            // Edição Única (clicou em NÃO)
            await pool.query(`
                UPDATE fin_lancamentos 
                SET descricao = $1, valor = $2, data_vencimento = $3, status = $4, tipo = $5, categoria_id = $6, conta_id = $7
                WHERE id = $8
            `, [descricao, valor, data_vencimento, status, tipo, categoria_id || null, conta_id || null, req.params.id]);
        }
        
        res.json({ sucesso: true });
    } catch (e) {
        res.status(500).json({ erro: "Erro ao atualizar lançamento" });
    }
});

// 4. Deletar Lançamento (AGORA COM SUPORTE A CONTAS ANTIGAS ÓRFÃS)
app.delete('/api/financeiro/lancamentos/:id', async (req, res) => {
    try {
        const { futuros } = req.query;
        const itemAtual = (await pool.query('SELECT * FROM fin_lancamentos WHERE id = $1', [req.params.id])).rows[0];

        if (futuros === 'true' && itemAtual && itemAtual.recorrente) {
            
            if (itemAtual.grupo_recorrencia) {
                // 1A. CONTAS NOVAS: Apaga a família pelo DNA
                await pool.query('DELETE FROM fin_lancamentos WHERE grupo_recorrencia = $1 AND data_vencimento >= $2', [itemAtual.grupo_recorrencia, itemAtual.data_vencimento]);
            } else {
                // 1B. CONTAS ANTIGAS (Plano B): Caça as órfãs similares para apagar juntas
                const descBase = itemAtual.descricao.replace(/\s\(\d+\/\d+\)$/, '');
                await pool.query('DELETE FROM fin_lancamentos WHERE descricao LIKE $1 AND valor = $2 AND data_vencimento >= $3 AND recorrente = true', [descBase + '%', itemAtual.valor, itemAtual.data_vencimento]);
            }
            
        } else {
            // Apaga uma linha única
            await pool.query('DELETE FROM fin_lancamentos WHERE id = $1', [req.params.id]);
        }
        res.json({ sucesso: true });
    } catch (e) {
        res.status(500).json({ erro: "Erro ao deletar lançamento" });
    }
});

// 5. Buscar Categorias Ordenadas por Drag-and-Drop (ESTRUTURA PAI E FILHO YAMPA)
app.get('/api/financeiro/categorias', async (req, res) => {
    try {
        await pool.query("ALTER TABLE fin_categorias ADD COLUMN IF NOT EXISTS ordem INTEGER DEFAULT 0");
        
        // 🧹 LIMPEZA INTELIGENTE: Remove os números velhos "1.1." "2.1" do banco de dados automaticamente
        await pool.query(`UPDATE fin_categorias SET nome = REGEXP_REPLACE(nome, '^[0-9]+\\.[0-9]+[\\.\\s\\-]*', '') WHERE nome ~ '^[0-9]+\\.[0-9]+[\\.\\s\\-]*'`);

        const check = await pool.query('SELECT COUNT(*) FROM fin_categorias');
        if (parseInt(check.rows[0].count) === 0) { 
            await pool.query(`
                INSERT INTO fin_categorias (nome, tipo, dre_ref, ordem) VALUES
                ('Loja Física (Balcão/Mesa)', 'Receita', 'receita_bruta', 1),
                ('Delivery (iFood, WhatsApp)', 'Receita', 'receita_bruta', 2),
                ('Impostos e DAS', 'Despesa', 'deducoes', 3),
                ('Taxas de Cartão/Maquininha', 'Despesa', 'deducoes', 4),
                ('Insumos e Bases (Leite, Açaí)', 'Despesa', 'cmv', 5),
                ('Embalagens', 'Despesa', 'cmv', 6),
                ('Bebidas e Revenda', 'Despesa', 'cmv', 7),
                ('Aluguel e Condomínio', 'Despesa', 'despesas_operacionais', 8),
                ('Energia Elétrica', 'Despesa', 'despesas_operacionais', 9),
                ('Entregadores / Motoboy', 'Despesa', 'despesas_vendas', 10),
                ('Marketing e Anúncios', 'Despesa', 'despesas_vendas', 11),
                ('Tarifas Bancárias', 'Despesa', 'despesas_financeiras', 12)
            `);
        }
        const lista = await pool.query('SELECT * FROM fin_categorias ORDER BY ordem ASC, id ASC');
        res.json(lista.rows);
    } catch (e) {
        console.error("ErroCategorias:", e);
        res.status(500).json({ erro: "Erro ao buscar categorias" });
    }
});

// 5.1 Criar Nova Categoria Personalizada
app.post('/api/financeiro/categorias', async (req, res) => {
    try {
        const { nome, tipo, dre_ref } = req.body;
        if (!nome || !tipo || !dre_ref) return res.status(400).json({ erro: "Dados incompletos" });

        // 🛡️ VACINAS ANTI-ERRO 500: Remove o limite de 100 caracteres do nome e garante a coluna de ordem!
        await pool.query("ALTER TABLE fin_categorias ALTER COLUMN nome TYPE TEXT");
        await pool.query("ALTER TABLE fin_categorias ADD COLUMN IF NOT EXISTS ordem INTEGER DEFAULT 0");

        const maxOrdem = await pool.query("SELECT COALESCE(MAX(ordem), 0) + 1 as proximo FROM fin_categorias");
        const proximaOrdem = maxOrdem.rows[0].proximo;

        await pool.query(
            "INSERT INTO fin_categorias (nome, tipo, dre_ref, ordem) VALUES ($1, $2, $3, $4)",
            [nome, tipo, dre_ref, proximaOrdem]
        );
        res.status(201).json({ sucesso: true });
    } catch (e) {
        console.error("Erro interno ao criar categoria:", e); 
        res.status(500).json({ erro: "Erro ao criar categoria" });
    }
});

// 5.2 Salvar Reordenação de Categorias (Bulk Update Drag and Drop)
app.put('/api/financeiro/categorias/ordem', async (req, res) => {
    try {
        // 🛡️ VACINA ANTI-ERRO 500: Garante a coluna antes de arrastar e soltar
        await pool.query("ALTER TABLE fin_categorias ADD COLUMN IF NOT EXISTS ordem INTEGER DEFAULT 0");

        for (let cat of req.body) {
            await pool.query('UPDATE fin_categorias SET ordem = $1 WHERE id = $2', [cat.ordem, cat.id]);
        }
        res.json({ sucesso: true });
    } catch (e) {
        console.error("Erro interno ao reordenar:", e);
        res.status(500).json({ erro: "Erro ao reordenar" });
    }
});

// 5.3 Deletar Categoria do Plano de Contas
app.delete('/api/financeiro/categorias/:id', async (req, res) => {
    try {
        await pool.query('DELETE FROM fin_categorias WHERE id = $1', [req.params.id]);
        res.json({ sucesso: true });
    } catch (e) {
        res.status(500).json({ erro: "Erro ao deletar categoria. Verifique se existem lançamentos usando ela." });
    }
});

// 5.4 Atualizar/Editar Nome da Categoria do Plano de Contas
app.put('/api/financeiro/categorias/:id', async (req, res) => {
    try {
        const { nome } = req.body;
        if (!nome) return res.status(400).json({ erro: "O nome é obrigatório" });

        // 🛡️ VACINA ANTI-ERRO 500: Garante que edições (Lápis) também aceitem textos infinitos
        await pool.query("ALTER TABLE fin_categorias ALTER COLUMN nome TYPE TEXT");

        await pool.query('UPDATE fin_categorias SET nome = $1 WHERE id = $2', [nome, req.params.id]);
        res.json({ sucesso: true });
    } catch (e) {
        console.error("Erro ao editar categoria:", e);
        res.status(500).json({ erro: "Erro ao editar categoria." });
    }
});

// 5.5 Ativar/Inativar Categoria do Plano de Contas
app.put('/api/financeiro/categorias/:id/status', async (req, res) => {
    try {
        await pool.query('UPDATE fin_categorias SET ativa = $1 WHERE id = $2', [req.body.ativa, req.params.id]);
        res.json({ sucesso: true });
    } catch (e) {
        console.error("Erro ao alterar status da categoria:", e);
        res.status(500).json({ erro: "Erro ao inativar categoria." });
    }
});

// 6. Relatório DRE Automatizado (Com Navegação por Mês e Chave de CMV)
app.get('/api/financeiro/dre', async (req, res) => {
    try {
        const { visao, mes, tipo_cmv } = req.query;
        let filtroStatus = visao === 'efetuado' ? " AND l.status = 'Pago'" : "";

        // Define o mês alvo (YYYY-MM) ou usa o mês atual no fuso de Brasília
        const mesAlvo = (mes && /^\d{4}-\d{2}$/.test(mes))
            ? mes
            : new Date().toLocaleDateString('en-CA', { timeZone: 'America/Sao_Paulo' }).slice(0, 7);

        const query = `
            SELECT c.dre_ref, COALESCE(SUM(l.valor), 0) as total 
            FROM fin_lancamentos l
            JOIN fin_categorias c ON l.categoria_id = c.id
            WHERE TO_CHAR(l.data_vencimento, 'YYYY-MM') = $1
            ${filtroStatus}
            GROUP BY c.dre_ref
        `;
        const resultado = await pool.query(query, [mesAlvo]);
        
        const vendasMesQuery = await pool.query(`
            SELECT COALESCE(SUM(valor_total), 0) as total, COALESCE(SUM(custo_real), 0) as custo_consumido 
            FROM vendas 
            WHERE status NOT ILIKE '%cancelad%'
            AND status != 'Aguardando Pagamento'
            AND TO_CHAR(data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo', 'YYYY-MM') = $1
        `, [mesAlvo]);
        const faturamentoAutomaticoMes = parseFloat(vendasMesQuery.rows[0].total);
        const cmvConsumidoMes = parseFloat(vendasMesQuery.rows[0].custo_consumido);

        const dre = {
            mes_referencia: mesAlvo,
            receita_bruta: 0, deducoes: 0, cmv: 0, 
            despesas_vendas: 0, despesas_operacionais: 0, 
            investimentos: 0, despesas_financeiras: 0, 
            distribuicao_lucros: 0, outras_receitas: 0, nao_operacional: 0,
            aporte_capital: 0,
            detalhes: {}
        };

        resultado.rows.forEach(row => {
            if (dre[row.dre_ref] !== undefined) dre[row.dre_ref] = parseFloat(row.total);
        });

        const queryDetalhes = `
            SELECT c.dre_ref, c.nome, COALESCE(SUM(l.valor), 0) as total 
            FROM fin_lancamentos l
            JOIN fin_categorias c ON l.categoria_id = c.id
            WHERE TO_CHAR(l.data_vencimento, 'YYYY-MM') = $1
            ${filtroStatus}
            GROUP BY c.dre_ref, c.nome
            ORDER BY total DESC
        `;
        const resDetalhes = await pool.query(queryDetalhes, [mesAlvo]);
        resDetalhes.rows.forEach(r => {
            if (!dre.detalhes[r.dre_ref]) dre.detalhes[r.dre_ref] = [];
            dre.detalhes[r.dre_ref].push({ nome: r.nome, total: parseFloat(r.total) });
        });

        if (!dre.detalhes['receita_bruta']) dre.detalhes['receita_bruta'] = [];
        if (faturamentoAutomaticoMes > 0) {
            dre.detalhes['receita_bruta'].unshift({ nome: 'Faturamento de Vendas (PDV/Delivery)', total: faturamentoAutomaticoMes });
        }

        // Guarda ambos os custos (Boletos de Compras vs Ficha Técnica) e seus detalhes
        const detalhesCompras = dre.detalhes['cmv'] || [];
        dre.cmv_financeiro = dre.cmv;
        dre.cmv_ficha = cmvConsumidoMes;

        if (tipo_cmv === 'compras') {
            dre.cmv = dre.cmv_financeiro;
            dre.detalhes['cmv'] = detalhesCompras.length > 0
                ? detalhesCompras
                : [{ nome: 'Nenhuma compra de insumo lançada no período', total: 0 }];
        } else {
            dre.cmv = cmvConsumidoMes;
            dre.detalhes['cmv'] = [
                { nome: 'Custo das Fichas Técnicas (Insumos Consumidos)', total: cmvConsumidoMes },
                ...detalhesCompras.map(d => ({ nome: `[Ref. Boleto/Compra] ${d.nome}`, total: d.total }))
            ];
        }

        dre.receita_bruta = dre.receita_bruta + faturamentoAutomaticoMes;
        dre.outras_receitas = dre.outras_receitas + dre.aporte_capital;

        dre.receita_liquida = dre.receita_bruta - dre.deducoes;
        dre.lucro_bruto = dre.receita_liquida - dre.cmv;
        
        const total_despesas = dre.despesas_operacionais + dre.despesas_vendas;
        dre.resultado_operacional = dre.lucro_bruto - total_despesas;
        
        dre.lucro_liquido = dre.resultado_operacional + dre.outras_receitas - (dre.despesas_financeiras + dre.nao_operacional + dre.distribuicao_lucros + dre.investimentos);

        res.json(dre);
    } catch (e) {
        console.error("Erro no DRE:", e);
        res.status(500).json({ erro: "Erro ao calcular DRE" });
    }
});

// 7. Gerenciar Contas Bancárias (Bancos) com Saldo Dinâmico Real
app.get('/api/financeiro/bancos', async (req, res) => {
    try {
        const checkLista = await pool.query('SELECT * FROM fin_contas_bancarias');
        if (checkLista.rows.length === 0) {
            await pool.query(`INSERT INTO fin_contas_bancarias (nome, saldo_inicial) VALUES ('Caixa Físico (Gaveta)', 0)`);
        }

        // Calcula o saldo somando entradas pagas e subtraindo saídas pagas em tempo real
        const querySaldos = `
            SELECT 
                b.id, b.nome, b.saldo_inicial,
                COALESCE(SUM(CASE WHEN l.tipo = 'Receita' AND l.status = 'Pago' THEN l.valor ELSE 0 END), 0) as entradas,
                COALESCE(SUM(CASE WHEN l.tipo = 'Despesa' AND l.status = 'Pago' THEN l.valor ELSE 0 END), 0) as saidas
            FROM fin_contas_bancarias b
            LEFT JOIN fin_lancamentos l ON b.id = l.conta_id
            GROUP BY b.id, b.nome, b.saldo_inicial
            ORDER BY b.id ASC
        `;
        
        const resultado = await pool.query(querySaldos);
        const bancosComSaldo = resultado.rows.map(banco => ({
            id: banco.id,
            nome: banco.nome,
            saldo_inicial: parseFloat(banco.saldo_inicial),
            saldo_atual: parseFloat(banco.saldo_inicial) + parseFloat(banco.entradas) - parseFloat(banco.saidas)
        }));

        res.json(bancosComSaldo);
    } catch (e) {
        console.error("Erro bancos:", e);
        res.status(500).json({ erro: "Erro ao buscar contas" });
    }
});

app.post('/api/financeiro/bancos', async (req, res) => {
    try {
        const novoBanco = await pool.query(`
            INSERT INTO fin_contas_bancarias (nome, saldo_inicial)
            VALUES ($1, $2) RETURNING *
        `, [req.body.nome, req.body.saldo_inicial || 0]);
        res.status(201).json({ sucesso: true, banco: novoBanco.rows[0] });
    } catch (e) {
        res.status(500).json({ erro: "Erro ao criar conta bancária" });
    }
});

// 8. Atualizar/Editar Conta Bancária
app.put('/api/financeiro/bancos/:id', async (req, res) => {
    try {
        await pool.query('UPDATE fin_contas_bancarias SET nome = $1, saldo_inicial = $2 WHERE id = $3', [req.body.nome, req.body.saldo_inicial || 0, req.params.id]);
        res.json({ sucesso: true });
    } catch (e) {
        res.status(500).json({ erro: "Erro ao atualizar banco" });
    }
});

// 9. Deletar Conta Bancária
app.delete('/api/financeiro/bancos/:id', async (req, res) => {
    try {
        await pool.query('DELETE FROM fin_contas_bancarias WHERE id = $1', [req.params.id]);
        res.json({ sucesso: true });
    } catch (e) {
        res.status(500).json({ erro: "Erro ao deletar banco" });
    }
});


// 9. Dados para os Gráficos do Dashboard Financeiro
app.get('/api/financeiro/graficos', verificarToken, async (req, res) => {
    try {
        // 1. Receitas vs Despesas (Mês Atual) - IGNORANDO TRANSFERÊNCIAS (movimentacao_interna) E PEGANDO SÓ O PAGO
        const despesasQuery = await pool.query(`
            SELECT COALESCE(SUM(l.valor), 0) as total 
            FROM fin_lancamentos l
            JOIN fin_categorias c ON l.categoria_id = c.id
            WHERE l.tipo = 'Despesa' AND l.status = 'Pago'
            AND c.dre_ref != 'movimentacao_interna' 
            AND EXTRACT(MONTH FROM l.data_vencimento) = EXTRACT(MONTH FROM CURRENT_DATE) 
            AND EXTRACT(YEAR FROM l.data_vencimento) = EXTRACT(YEAR FROM CURRENT_DATE)
        `);
        
        const receitasQuery = await pool.query(`
            SELECT COALESCE(SUM(l.valor), 0) as total 
            FROM fin_lancamentos l
            JOIN fin_categorias c ON l.categoria_id = c.id
            WHERE l.tipo = 'Receita' AND l.status = 'Pago'
            AND c.dre_ref != 'movimentacao_interna' 
            AND EXTRACT(MONTH FROM l.data_vencimento) = EXTRACT(MONTH FROM CURRENT_DATE) 
            AND EXTRACT(YEAR FROM l.data_vencimento) = EXTRACT(YEAR FROM CURRENT_DATE)
        `);
        
        const vendasQuery = await pool.query(`
            SELECT COALESCE(SUM(valor_total), 0) as total 
            FROM vendas 
            WHERE status NOT ILIKE '%cancelad%' 
            AND status != 'Aguardando Pagamento'
            AND EXTRACT(MONTH FROM (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo')) = EXTRACT(MONTH FROM (CURRENT_TIMESTAMP AT TIME ZONE 'America/Sao_Paulo')::date) 
            AND EXTRACT(YEAR FROM (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo')) = EXTRACT(YEAR FROM (CURRENT_TIMESTAMP AT TIME ZONE 'America/Sao_Paulo')::date)
        `);

        // Total de Receitas limpo (sem dupla contagem do fechamento de caixa que gera "movimentacao_interna")
        const totalReceitas = parseFloat(receitasQuery.rows[0].total) + parseFloat(vendasQuery.rows[0].total);
        const totalDespesas = parseFloat(despesasQuery.rows[0].total);

        // 2. Onde o dinheiro está indo? (Ignorando transferências e fechamentos)
        const despesasPorCategoria = await pool.query(`
            SELECT c.nome, SUM(l.valor) as total
            FROM fin_lancamentos l
            JOIN fin_categorias c ON l.categoria_id = c.id
            WHERE l.tipo = 'Despesa' AND l.status = 'Pago'
            AND c.dre_ref != 'movimentacao_interna'
            AND EXTRACT(MONTH FROM l.data_vencimento) = EXTRACT(MONTH FROM (CURRENT_TIMESTAMP AT TIME ZONE 'America/Sao_Paulo')::date) 
            AND EXTRACT(YEAR FROM l.data_vencimento) = EXTRACT(YEAR FROM (CURRENT_TIMESTAMP AT TIME ZONE 'America/Sao_Paulo')::date)
            GROUP BY c.nome
            ORDER BY total DESC
        `);

        // 3. Canais de Venda
        const canaisQuery = await pool.query(`
            SELECT origem, SUM(valor_total) as total
            FROM vendas
            WHERE status NOT ILIKE '%cancelad%' 
            AND status != 'Aguardando Pagamento'
            AND EXTRACT(MONTH FROM (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo')) = EXTRACT(MONTH FROM (CURRENT_TIMESTAMP AT TIME ZONE 'America/Sao_Paulo')::date) 
            AND EXTRACT(YEAR FROM (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo')) = EXTRACT(YEAR FROM (CURRENT_TIMESTAMP AT TIME ZONE 'America/Sao_Paulo')::date)
            GROUP BY origem
            ORDER BY total DESC
        `);

        // 4. Inteligência do Ponto de Equilíbrio
        const dreQuery = await pool.query(`
            SELECT c.dre_ref, COALESCE(SUM(l.valor), 0) as total 
            FROM fin_lancamentos l JOIN fin_categorias c ON l.categoria_id = c.id
            WHERE l.status = 'Pago'
            AND EXTRACT(MONTH FROM l.data_vencimento) = EXTRACT(MONTH FROM CURRENT_DATE) 
            AND EXTRACT(YEAR FROM l.data_vencimento) = EXTRACT(YEAR FROM CURRENT_DATE)
            GROUP BY c.dre_ref
        `);
        const dre = { deducoes: 0, cmv: 0, despesas_vendas: 0, despesas_operacionais: 0, despesas_financeiras: 0 };
        dreQuery.rows.forEach(r => { if(dre[r.dre_ref] !== undefined) dre[r.dre_ref] = parseFloat(r.total); });
        
        const custosVariaveis = dre.deducoes + dre.cmv + dre.despesas_vendas;
        const custosFixos = dre.despesas_operacionais + dre.despesas_financeiras;
        
        // Evita divisão por zero se não tiver receita ainda
        let margemContribuicao = totalReceitas > 0 ? ((totalReceitas - custosVariaveis) / totalReceitas) : 0.3; 
        if (margemContribuicao <= 0) margemContribuicao = 0.01;
        
        let pontoEquilibrio = custosFixos / margemContribuicao;
        if (pontoEquilibrio === 0) pontoEquilibrio = 1000; // Valor apenas para formar o visual inicial
        
        const metaReceita = pontoEquilibrio * 1.30; // Sugere meta de lucro 30% acima da sobrevivência

        // ==========================================
        // 📦 NOVA INTELIGÊNCIA: RAIO-X DO ESTOQUE
        // ==========================================
        const insumosQuery = await pool.query(`SELECT SUM(estoque * custo) as total_investido FROM insumos WHERE estoque > 0`);
        const produtosEstoqueQuery = await pool.query(`SELECT SUM(estoque * custo) as total_investido, SUM(estoque * preco) as total_potencial FROM produtos WHERE controlar_estoque = true AND estoque > 0`);

        const investidoInsumos = parseFloat(insumosQuery.rows[0].total_investido) || 0;
        const investidoProdutos = parseFloat(produtosEstoqueQuery.rows[0].total_investido) || 0;
        const potencialProdutos = parseFloat(produtosEstoqueQuery.rows[0].total_potencial) || 0;

        // O Motor descobre o seu "Markup" real (Faturamento dividido pelo Custo). Padrão: 3x
        let markupGeral = 3; 
        if (dre.cmv > 0 && totalReceitas > 0) {
            markupGeral = totalReceitas / dre.cmv;
        }
        
        // Projeta o ganho dos ingredientes usando a margem de lucro comprovada da sua loja
        const potencialInsumos = investidoInsumos * markupGeral;

        const totalInvestido = investidoInsumos + investidoProdutos;
        const totalPotencial = potencialInsumos + potencialProdutos;
        const lucroProjetado = totalPotencial - totalInvestido;

        // Envia tudo para a tela (Adicionamos o objeto estoque_metrics)
        res.json({
            resumo_mes: { receitas: totalReceitas, despesas: totalDespesas },
            despesas_pizza: despesasPorCategoria.rows,
            canais_venda: canaisQuery.rows,
            ponto_equilibrio: { pe: pontoEquilibrio, meta: metaReceita, atual: totalReceitas },
            estoque_metrics: { investido: totalInvestido, potencial: totalPotencial, lucro: lucroProjetado }
        });
    } catch (e) {
        console.error("Erro nos gráficos:", e);
        res.status(500).json({ erro: "Erro ao carregar dados dos gráficos" });
    }
});

// ==========================================
// 11. Relatório de Fluxo de Caixa (Regime de Caixa com Carry Over)
// ==========================================
app.get('/api/financeiro/fluxo-caixa', verificarToken, async (req, res) => {
    try {
        // 1. Gera o esqueleto de 12 meses: 5 meses passados + Mês Atual + 6 meses no futuro
        const meses = [];
        let dataInicioJanela = null;
        
        for (let i = -5; i <= 6; i++) {
            const d = new Date();
            // 🛡️ VACINA ANTI-PULO: Trava no dia 1 para não bugar em meses de 31 dias
            d.setDate(1); 
            d.setMonth(d.getMonth() + i);
            const ano = d.getFullYear();
            const mes = String(d.getMonth() + 1).padStart(2, '0');
            meses.push(`${ano}-${mes}`);
            if (i === -5) dataInicioJanela = `${ano}-${mes}-01`;
        }

        // 2. 🧠 A MÁGICA DO CARRY OVER: Calcula TUDO que a empresa faturou e gastou ANTES da nossa tabela começar
        const bancosQuery = await pool.query("SELECT COALESCE(SUM(saldo_inicial), 0) as total FROM fin_contas_bancarias");
        const saldoBancosOrigem = parseFloat(bancosQuery.rows[0].total);

        const { visao } = req.query; // Permite alternar entre 'previsto' e 'efetuado' no mês atual

        // 📅 Respeita a Data de Corte da Virada de Ano para não puxar sujeira do ano anterior
        const configCorte = await pool.query("SELECT valor FROM configuracoes WHERE chave = 'fin_data_corte'");
        const dataCorte = configCorte.rows[0]?.valor || '2020-01-01';
        const dataFiltroInicial = dataInicioJanela > dataCorte ? dataInicioJanela : dataCorte;

        const vendasPassadoQuery = await pool.query(`
            SELECT COALESCE(SUM(valor_total), 0) as total FROM vendas 
            WHERE status NOT ILIKE '%cancelad%' AND status != 'Aguardando Pagamento'
            AND (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo')::date >= $1
            AND (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo')::date < $2
        `, [dataCorte, dataInicioJanela]);
        
        const lancamentosPassadoQuery = await pool.query(`
            SELECT tipo, COALESCE(SUM(valor), 0) as total FROM fin_lancamentos 
            WHERE data_vencimento >= $1 AND data_vencimento < $2 AND status = 'Pago' 
            AND categoria_id IN (SELECT id FROM fin_categorias WHERE dre_ref != 'movimentacao_interna')
            GROUP BY tipo
        `, [dataCorte, dataInicioJanela]);

        let receitasPassado = parseFloat(vendasPassadoQuery.rows[0].total);
        let despesasPassado = 0;
        lancamentosPassadoQuery.rows.forEach(r => {
            if (r.tipo === 'Receita') receitasPassado += parseFloat(r.total);
            if (r.tipo === 'Despesa') despesasPassado += parseFloat(r.total);
        });

        // Montante exato da empresa no primeiro dia do nosso Dashboard (a partir da data de corte)
        let saldoAcumulado = saldoBancosOrigem + receitasPassado - despesasPassado; 

        // 3. Busca os dados apenas da janela de 12 meses respeitando a data de corte
        const vendasQuery = await pool.query(`
            SELECT TO_CHAR(data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo', 'YYYY-MM') as mes, COALESCE(SUM(valor_total), 0) as total
            FROM vendas 
            WHERE status NOT ILIKE '%cancelad%' AND status != 'Aguardando Pagamento'
            AND (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo')::date >= $1 
            GROUP BY mes
        `, [dataFiltroInicial]);

        const lancamentosQuery = await pool.query(`
            SELECT TO_CHAR(l.data_vencimento, 'YYYY-MM') as mes, c.dre_ref, c.nome, c.tipo, l.status, COALESCE(SUM(l.valor), 0) as total
            FROM fin_lancamentos l JOIN fin_categorias c ON l.categoria_id = c.id
            WHERE c.dre_ref != 'movimentacao_interna' AND l.data_vencimento >= $1
            GROUP BY mes, c.dre_ref, c.nome, c.tipo, l.status
        `, [dataFiltroInicial]);

        const dataAtual = new Date();
        const mesAtualStr = `${dataAtual.getFullYear()}-${String(dataAtual.getMonth() + 1).padStart(2, '0')}`;

        // 4. Monta a escadinha e rola o saldo
        const fluxoCaixa = [];
        for (let mes of meses) {
            const vendasMes = parseFloat(vendasQuery.rows.find(v => v.mes === mes)?.total || 0);
            const lancamentosMes = lancamentosQuery.rows.filter(l => l.mes === mes);
            
            let receitas_manuais = 0;
            let cmv = 0, desp_op = 0, desp_vendas = 0, impostos = 0, financeiras = 0, investimentos = 0;
            let detalhes = { receitas_manuais: {}, cmv: {}, despesas_operacionais: {}, despesas_vendas: {}, deducoes: {}, financeiras_invest: {} };

            lancamentosMes.forEach(l => {
                // Se a chave estiver em 'efetuado', ignora contas pendentes também no mês atual para bater com o saldo bancário de hoje
                if (visao === 'efetuado' && l.status !== 'Pago') return;
                if (mes < mesAtualStr && l.status !== 'Pago') return;

                const valor = parseFloat(l.total);
                if (l.tipo === 'Receita') {
                    receitas_manuais += valor;
                    detalhes.receitas_manuais[l.nome] = (detalhes.receitas_manuais[l.nome] || 0) + valor;
                } else if (l.tipo === 'Despesa') {
                    if (l.dre_ref === 'cmv') { cmv += valor; detalhes.cmv[l.nome] = (detalhes.cmv[l.nome] || 0) + valor; }
                    else if (l.dre_ref === 'despesas_operacionais') { desp_op += valor; detalhes.despesas_operacionais[l.nome] = (detalhes.despesas_operacionais[l.nome] || 0) + valor; }
                    else if (l.dre_ref === 'despesas_vendas') { desp_vendas += valor; detalhes.despesas_vendas[l.nome] = (detalhes.despesas_vendas[l.nome] || 0) + valor; }
                    else if (l.dre_ref === 'deducoes') { impostos += valor; detalhes.deducoes[l.nome] = (detalhes.deducoes[l.nome] || 0) + valor; }
                    else { financeiras += valor; detalhes.financeiras_invest[l.nome] = (detalhes.financeiras_invest[l.nome] || 0) + valor; }
                }
            });

            const formatDetails = (obj) => Object.keys(obj).map(k => ({ nome: k, total: obj[k] }));

            const receita_total = vendasMes + receitas_manuais;
            const despesa_total = cmv + desp_op + desp_vendas + impostos + financeiras + investimentos;
            
            // 👇 EXECUTA A ROLAGEM MÊS A MÊS
            const saldo_inicial_mes = saldoAcumulado;
            const geracao_caixa = receita_total - despesa_total; // O que sobrou SÓ no mês
            saldoAcumulado += geracao_caixa; // Soma à conta bancária e empurra pro próximo mês
            const saldo_final_mes = saldoAcumulado;

            fluxoCaixa.push({
                mes,
                saldo_inicial: saldo_inicial_mes,
                receita_vendas: vendasMes,
                receitas_manuais,
                receita_total,
                cmv, desp_op, desp_vendas, impostos, financeiras, investimentos,
                despesa_total,
                saldo_mes: geracao_caixa, // Antigo "Sobra"
                saldo_final: saldo_final_mes,
                detalhes: {
                    receitas_manuais: formatDetails(detalhes.receitas_manuais),
                    cmv: formatDetails(detalhes.cmv),
                    despesas_operacionais: formatDetails(detalhes.despesas_operacionais),
                    despesas_vendas: formatDetails(detalhes.despesas_vendas),
                    deducoes: formatDetails(detalhes.deducoes),
                    financeiras_invest: formatDetails(detalhes.financeiras_invest)
                }
            });
        }

        res.json(fluxoCaixa);
    } catch (e) {
        console.error("Erro no Fluxo de Caixa:", e);
        res.status(500).json({ erro: "Erro ao gerar fluxo de caixa" });
    }
});

// ==========================================
// 12. Executar Transferência entre Contas com Dedução de Taxas (Auditoria)
// ==========================================
app.post('/api/financeiro/transferencias', async (req, res) => {
    let client; // 🛡️ Criamos a variável do 'funcionário exclusivo'
    try {
        const { conta_origem_id, conta_destino_id, valor_bruto, taxa, descricao, data_transferencia } = req.body;
        
        const vBruto = parseFloat(valor_bruto);
        const vTaxa = parseFloat(taxa) || 0;
        const vLiquido = vBruto - vTaxa;
        
        // 🛡️ Tratamento de segurança: se vier vazio do frontend, vira null para não quebrar o banco
        const contaOrigem = conta_origem_id ? parseInt(conta_origem_id) : null;
        const contaDestino = conta_destino_id ? parseInt(conta_destino_id) : null;
        
        const dataAtual = data_transferencia || new Date().toISOString().split('T')[0];

        let catResult = await pool.query("SELECT id FROM fin_categorias WHERE dre_ref = 'movimentacao_interna' LIMIT 1");
        if (catResult.rows.length === 0) {
            catResult = await pool.query("INSERT INTO fin_categorias (nome, tipo, dre_ref) VALUES ('Transferência / Fechamento', 'Receita', 'movimentacao_interna') RETURNING id");
        }
        const categoriaInternaId = catResult.rows[0].id;

        // 👇 NOVO: O Auditor agora procura especificamente pela subconta de Taxas/Maquininha
        let catTaxaResult = await pool.query("SELECT id FROM fin_categorias WHERE dre_ref = 'deducoes' AND (nome ILIKE '%Maquininha%' OR nome ILIKE '%Cartão%' OR nome ILIKE '%Cartao%') LIMIT 1");
        
        // Plano B: Se a conta não for encontrada (nome alterado), ele pega a primeira disponível para não quebrar a transação
        if (catTaxaResult.rows.length === 0) {
            catTaxaResult = await pool.query("SELECT id FROM fin_categorias WHERE dre_ref = 'deducoes' LIMIT 1");
        }
        
        const categoriaTaxaId = catTaxaResult.rows[0]?.id || null;

        // 🚀 A MÁGICA ACONTECE AQUI: Pegamos uma conexão exclusiva
        client = await pool.connect();
        await client.query('BEGIN');

        await client.query(`
            INSERT INTO fin_lancamentos (descricao, valor, data_vencimento, status, tipo, categoria_id, conta_id)
            VALUES ($1, $2, $3, 'Pago', 'Despesa', $4, $5)
        `, [`[Saída Transferência] ${descricao}`, vBruto, dataAtual, categoriaInternaId, contaOrigem]);

        await client.query(`
            INSERT INTO fin_lancamentos (descricao, valor, data_vencimento, status, tipo, categoria_id, conta_id)
            VALUES ($1, $2, $3, 'Pago', 'Receita', $4, $5)
        `, [`[Entrada Transferência] ${descricao}`, vLiquido, dataAtual, categoriaInternaId, contaDestino]);

        if (vTaxa > 0 && categoriaTaxaId) {
            await client.query(`
                INSERT INTO fin_lancamentos (descricao, valor, data_vencimento, status, tipo, categoria_id, conta_id)
                VALUES ($1, $2, $3, 'Pago', 'Despesa', $4, $5)
            `, [`[Taxa Maquininha] ${descricao}`, vTaxa, dataAtual, categoriaTaxaId, contaOrigem]);
        }

        await client.query('COMMIT');
        res.json({ sucesso: true });
    } catch (e) {
        // Se der erro, cancelamos apenas as ações desse funcionário
        if (client) await client.query('ROLLBACK');
        console.error("Erro na transferência:", e);
        res.status(500).json({ erro: "Erro ao processar transferência" });
    } finally {
        // Sempre devolvemos o funcionário para o grupo (pool) ao terminar
        if (client) client.release();
    }
});

// ==========================================
// 13. CENTRAL DE ALERTAS INTELIGENTES (CFO VIRTUAL)
// ==========================================
app.get('/api/financeiro/alertas', async (req, res) => {
    try {
        // 1. Dados do DRE (Mês Atual)
        const queryDRE = `
            SELECT c.dre_ref, COALESCE(SUM(l.valor), 0) as total 
            FROM fin_lancamentos l JOIN fin_categorias c ON l.categoria_id = c.id
            WHERE EXTRACT(MONTH FROM l.data_vencimento) = EXTRACT(MONTH FROM CURRENT_DATE) 
            AND EXTRACT(YEAR FROM l.data_vencimento) = EXTRACT(YEAR FROM CURRENT_DATE)
            AND l.status = 'Pago'
            GROUP BY c.dre_ref
        `;
        const resDRE = await pool.query(queryDRE);
        const dre = { cmv: 0, despesas_operacionais: 0, despesas_financeiras: 0, deducoes: 0, despesas_vendas: 0 };
        resDRE.rows.forEach(r => { if(dre[r.dre_ref] !== undefined) dre[r.dre_ref] = parseFloat(r.total); });
        
        // 2. Faturamento Bruto, Ticket Médio e Custo Real
        const vendasMes = await pool.query("SELECT COALESCE(SUM(valor_total), 0) as total, COALESCE(SUM(custo_real), 0) as custo_consumido, COUNT(*) as qtd FROM vendas WHERE status NOT ILIKE '%cancelad%' AND EXTRACT(MONTH FROM data_hora) = EXTRACT(MONTH FROM CURRENT_DATE) AND EXTRACT(YEAR FROM data_hora) = EXTRACT(YEAR FROM CURRENT_DATE)");
        const faturamentoPDV = parseFloat(vendasMes.rows[0].total);
        const cmvConsumido = parseFloat(vendasMes.rows[0].custo_consumido);
        const qtdPedidos = parseInt(vendasMes.rows[0].qtd) || 1;
        
        const receitasManuais = await pool.query("SELECT COALESCE(SUM(l.valor), 0) as total FROM fin_lancamentos l JOIN fin_categorias c ON l.categoria_id = c.id WHERE l.tipo = 'Receita' AND l.status = 'Pago' AND c.dre_ref != 'movimentacao_interna' AND EXTRACT(MONTH FROM l.data_vencimento) = EXTRACT(MONTH FROM CURRENT_DATE) AND EXTRACT(YEAR FROM l.data_vencimento) = EXTRACT(YEAR FROM CURRENT_DATE)");
        const faturamentoTotal = faturamentoPDV + parseFloat(receitasManuais.rows[0].total);
        const ticketMedio = faturamentoTotal / qtdPedidos;

        // 3. Saldo em Bancos (Excluindo Caixa Físico/Gaveta)
        const bancos = await pool.query(`
            SELECT b.saldo_inicial,
            COALESCE((SELECT SUM(valor) FROM fin_lancamentos WHERE conta_id = b.id AND tipo = 'Receita' AND status = 'Pago'), 0) as entradas,
            COALESCE((SELECT SUM(valor) FROM fin_lancamentos WHERE conta_id = b.id AND tipo = 'Despesa' AND status = 'Pago'), 0) as saidas
            FROM fin_contas_bancarias b
            WHERE b.nome NOT ILIKE '%Caixa Físico%' AND b.nome NOT ILIKE '%Gaveta%'
        `);
        let saldoCaixa = 0;
        bancos.rows.forEach(b => saldoCaixa += parseFloat(b.saldo_inicial) + parseFloat(b.entradas) - parseFloat(b.saidas));

        // 4. Montagem dos Alertas
        const alertas = [];
        
        // A) Termômetro do CMV e Desperdício
        const cmvFinanceiro = dre.cmv; // O que foi pago a fornecedores
        const diferencaEstoque = cmvFinanceiro - cmvConsumido;
        let pctCMVReal = faturamentoTotal > 0 ? (cmvConsumido / faturamentoTotal) * 100 : 0;
        
        if (pctCMVReal > 35) {
            alertas.push({ tipo: 'perigo', icone: 'soup_kitchen', titulo: `Custo da Receita Elevado (${pctCMVReal.toFixed(1)}%)`, texto: 'Sua Ficha Técnica está cara! O ideal é abaixo de 35%. Reveja as porções de açaí e adicionais ou aumente os preços.' });
        } else if (pctCMVReal > 0) {
            alertas.push({ tipo: 'sucesso', icone: 'verified', titulo: `Ficha Técnica Saudável (${pctCMVReal.toFixed(1)}%)`, texto: 'As porções dos produtos vendidos estão com a margem de lucro perfeita.' });
        }

        if (diferencaEstoque > (faturamentoTotal * 0.05)) { // Mais de 5% de diferença
            alertas.push({ tipo: 'alerta', icone: 'inventory', titulo: `Estoque Parado ou Perda (R$ ${diferencaEstoque.toFixed(2).replace('.', ',')})`, texto: 'Você pagou muito mais aos fornecedores do que as vendas consumiram. Verifique se há muita mercadoria estocada nas geladeiras ou desperdício na montagem.' });
        }

        // B) Radar de Custos Fixos
        const custosFixos = dre.despesas_operacionais + dre.despesas_financeiras;
        let pctFixos = faturamentoTotal > 0 ? (custosFixos / faturamentoTotal) * 100 : 0;
        if (pctFixos > 30 && faturamentoTotal > 0) {
            alertas.push({ tipo: 'alerta', icone: 'domain', titulo: `Custos Fixos Altos (${pctFixos.toFixed(1)}%)`, texto: 'O custo para manter as portas abertas está engolindo sua margem. O ideal é abaixo de 25%. Aumente o volume de vendas!' });
        } else if (pctFixos > 0) {
            alertas.push({ tipo: 'sucesso', icone: 'domain_verification', titulo: 'Custos Fixos Controlados', texto: 'Sua estrutura está enxuta e adequada para o seu volume de vendas mensal.' });
        }

        // C) Fôlego de Caixa (Capital de Giro)
        if (custosFixos > 0) {
            const mesesFolego = saldoCaixa / custosFixos;
            const diasFolego = Math.max(0, Math.round(mesesFolego * 30));
            if (diasFolego < 30) {
                alertas.push({ tipo: 'perigo', icone: 'warning', titulo: `Fôlego Crítico (${diasFolego} dias)`, texto: 'Com o saldo nos bancos, a empresa sobrevive menos de 1 mês. Segure gastos não essenciais imediatamente!' });
            } else if (diasFolego < 90) {
                alertas.push({ tipo: 'alerta', icone: 'health_and_safety', titulo: `Fôlego de Caixa (${diasFolego} dias)`, texto: 'Você tem caixa para cobrir de 1 a 3 meses. Continue poupando sua reserva de segurança.' });
            } else {
                alertas.push({ tipo: 'sucesso', icone: 'account_balance', titulo: `Fôlego Seguro (${diasFolego} dias)`, texto: 'Caixa blindado! Você sobrevive mais de 3 meses mesmo se não faturar nada.' });
            }
        }

        // D) Acelerador de Ticket Médio vs Ponto de Equilíbrio
        const custosVariaveis = dre.deducoes + dre.cmv + dre.despesas_vendas;
        let margemContribuicao = faturamentoTotal > 0 ? ((faturamentoTotal - custosVariaveis) / faturamentoTotal) : 0.3;
        if (margemContribuicao <= 0) margemContribuicao = 0.01;
        const pontoEquilibrio = custosFixos / margemContribuicao;

        if (faturamentoTotal < pontoEquilibrio) {
            const falta = pontoEquilibrio - faturamentoTotal;
            const tk = ticketMedio > 0 ? ticketMedio : 25;
            const clientesFaltam = Math.ceil(falta / tk);
            alertas.push({ tipo: 'dica', icone: 'rocket_launch', titulo: 'Meta de Empate Operacional', texto: `Faltam R$ ${falta.toFixed(2).replace('.', ',')} para pagar as contas do mês. Precisamos de ${clientesFaltam} clientes gastando R$ ${tk.toFixed(2).replace('.', ',')}. Ofereça adicionais!` });
        } else {
             alertas.push({ tipo: 'sucesso', icone: 'moving', titulo: 'Ponto de Equilíbrio Superado', texto: 'Todas as contas fixas do mês já estão pagas. Tudo que vender a partir de agora gera lucro limpo no caixa!' });
        }

        res.json(alertas);
    } catch (e) {
        console.error("Erro nos alertas:", e);
        res.status(500).json({ erro: "Erro ao gerar alertas" });
    }
});

// ==========================================
// 14. CONCILIAÇÃO BANCÁRIA INTELIGENTE (OFX/CSV) & MEMÓRIA DE REGRAS
// ==========================================
async function garantirEstruturaConciliacao() {
    await pool.query("ALTER TABLE fin_lancamentos ADD COLUMN IF NOT EXISTS hash_extrato VARCHAR(150)");
    await pool.query(`
        CREATE TABLE IF NOT EXISTS fin_regras_conciliacao (
            id SERIAL PRIMARY KEY,
            termo_busca VARCHAR(150) UNIQUE NOT NULL,
            categoria_id INTEGER,
            nome_limpo VARCHAR(150)
        )
    `);
}

app.get('/api/financeiro/conciliacao/regras', async (req, res) => {
    try {
        await garantirEstruturaConciliacao();
        const regras = await pool.query("SELECT * FROM fin_regras_conciliacao ORDER BY id DESC");
        const hashes = await pool.query("SELECT hash_extrato FROM fin_lancamentos WHERE hash_extrato IS NOT NULL");
        res.json({
            regras: regras.rows,
            hashes_existentes: hashes.rows.map(r => r.hash_extrato)
        });
    } catch (e) {
        res.status(500).json({ erro: "Erro ao buscar memória de conciliação" });
    }
});

// 🧹 Rota cirúrgica: Limpa lançamentos APENAS de um banco específico (para reimportar extrato sem afetar os outros bancos)
app.delete('/api/financeiro/bancos/:id/lancamentos', async (req, res) => {
    try {
        const result = await pool.query('DELETE FROM fin_lancamentos WHERE conta_id = $1', [req.params.id]);
        res.json({ sucesso: true, removidos: result.rowCount });
    } catch (e) {
        console.error("Erro ao limpar lançamentos do banco:", e);
        res.status(500).json({ erro: "Erro ao limpar lançamentos do banco" });
    }
});

app.post('/api/financeiro/conciliacao/importar-lote', async (req, res) => {
    let client;
    try {
        await garantirEstruturaConciliacao();
        const { conta_id, itens } = req.body;
        if (!conta_id || !Array.isArray(itens) || itens.length === 0) {
            return res.status(400).json({ erro: "Selecione o banco e ao menos 1 lançamento." });
        }

        client = await pool.connect();
        await client.query('BEGIN');

        let importados = 0;
        let ignorados = 0;
        const contadorHashLote = {};

        for (let item of itens) {
            let hashFinal = item.hash_extrato || null;

            // Se o banco (como o Sicredi) repetir o mesmo código/valor no mesmo arquivo, numera a ocorrência (#1, #2...) para não perder entradas reais
            if (hashFinal) {
                contadorHashLote[hashFinal] = (contadorHashLote[hashFinal] || 0) + 1;
                if (contadorHashLote[hashFinal] > 1) {
                    hashFinal = `${hashFinal}#${contadorHashLote[hashFinal]}`;
                }

                // Verifica duplicidade APENAS dentro da mesma conta bancária
                const dup = await client.query(
                    "SELECT id FROM fin_lancamentos WHERE hash_extrato = $1 AND conta_id = $2 LIMIT 1",
                    [hashFinal, conta_id]
                );
                if (dup.rows.length > 0) {
                    ignorados++;
                    continue;
                }
            }

            await client.query(`
                INSERT INTO fin_lancamentos (descricao, valor, data_vencimento, data_pagamento, status, tipo, categoria_id, conta_id, hash_extrato)
                VALUES ($1, $2, $3, $3, 'Pago', $4, $5, $6, $7)
            `, [item.descricao, Math.abs(parseFloat(item.valor)), item.data, item.tipo, item.categoria_id, conta_id, hashFinal]);
            importados++;

            if (item.salvar_regra && item.termo_regra && item.categoria_id) {
                const termoLimpo = item.termo_regra.trim().toUpperCase().substring(0, 140);
                if (termoLimpo.length >= 3) {
                    await client.query(`
                        INSERT INTO fin_regras_conciliacao (termo_busca, categoria_id, nome_limpo)
                        VALUES ($1, $2, $3)
                        ON CONFLICT (termo_busca) DO UPDATE SET categoria_id = EXCLUDED.categoria_id, nome_limpo = EXCLUDED.nome_limpo
                    `, [termoLimpo, item.categoria_id, item.descricao]);
                }
            }
        }

        await client.query('COMMIT');
        res.json({ sucesso: true, importados, ignorados });
    } catch (e) {
        if (client) await client.query('ROLLBACK');
        console.error("Erro ao importar extrato:", e);
        res.status(500).json({ erro: "Erro ao importar lote do extrato" });
    } finally {
        if (client) client.release();
    }
});

// ==========================================
// 15. VIRADA DE EXERCÍCIO & RESET FINANCEIRO 100% ICESOFT
// ==========================================
app.get('/api/financeiro/backup-lancamentos', async (req, res) => {
    try {
        const resLanc = await pool.query(`
            SELECT l.id, l.data_vencimento, l.descricao, l.tipo, l.valor, l.status, 
                   COALESCE(c.nome, 'Sem Categoria') as categoria, 
                   COALESCE(b.nome, 'Sem Banco') as banco
            FROM fin_lancamentos l
            LEFT JOIN fin_categorias c ON l.categoria_id = c.id
            LEFT JOIN fin_contas_bancarias b ON l.conta_id = b.id
            ORDER BY l.data_vencimento DESC
        `);
        res.json(resLanc.rows);
    } catch (e) {
        res.status(500).json({ erro: "Erro ao exportar backup" });
    }
});

app.post('/api/financeiro/virada-ano', async (req, res) => {
    let client;
    try {
        const { data_corte, bancos_iniciais, recriar_plano_icesoft } = req.body;
        client = await pool.connect();
        await client.query('BEGIN');

        // 1. Guarda backup interno no banco de dados antes de limpar
        await client.query(`
            CREATE TABLE IF NOT EXISTS fin_lancamentos_historico_backup (
                id_backup SERIAL PRIMARY KEY,
                data_backup TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                dados_originais JSONB
            )
        `);
        const atuais = await client.query("SELECT * FROM fin_lancamentos");
        if (atuais.rows.length > 0) {
            await client.query("INSERT INTO fin_lancamentos_historico_backup (dados_originais) VALUES ($1)", [JSON.stringify(atuais.rows)]);
        }

        // 2. Zera todos os lançamentos financeiros antigos
        await client.query("DELETE FROM fin_lancamentos");

        // 3. Instala o Plano de Contas 100% Sorveteria & Açaí (Icesoft)
        if (recriar_plano_icesoft) {
            await client.query("DELETE FROM fin_categorias");
            await client.query("ALTER TABLE fin_categorias ADD COLUMN IF NOT EXISTS ordem INTEGER DEFAULT 0");
            await client.query("ALTER TABLE fin_categorias ADD COLUMN IF NOT EXISTS ativa BOOLEAN DEFAULT true");

            const planoIcesoft = [
                // 1. Receitas Operacionais
                ['Vendas Loja Física (Balcão/Mesa)', 'Receita', 'receita_bruta', 1],
                ['Vendas Delivery Próprio (ConvertMenu)', 'Receita', 'receita_bruta', 2],
                ['Vendas iFood / Apps Terceiros', 'Receita', 'receita_bruta', 3],
                // 2. Deduções e Taxas
                ['Taxas Maquininha (SumUp / Mercado Pago)', 'Despesa', 'deducoes', 4],
                ['Taxas e Comissões iFood Pago', 'Despesa', 'deducoes', 5],
                ['Impostos (DAS / MEI / Simples)', 'Despesa', 'deducoes', 6],
                ['Cupons e Premiações Fidelidade', 'Despesa', 'deducoes', 7],
                // 3. CMV (Custo de Mercadoria - Sorveteria & Açaí)
                ['Caixas de Açaí, Sorvetes e Picolés (Bases)', 'Despesa', 'cmv', 8],
                ['Cremes e Caldas (Nutella, Avelã, Leitinho)', 'Despesa', 'cmv', 9],
                ['Lácteos (Leite em Pó, Leite Condensado, Creme de Leite)', 'Despesa', 'cmv', 10],
                ['Frutas Frescas (Morango, Banana, Uva, Kiwi)', 'Despesa', 'cmv', 11],
                ['Toppings Secos (Paçoca, Bis, Granola, Confete, Óreo)', 'Despesa', 'cmv', 12],
                ['Embalagens e Descartáveis (Copos, Potes, Tampas, Colheres)', 'Despesa', 'cmv', 13],
                ['Bebidas e Itens de Revenda (Água, Refrigerantes)', 'Despesa', 'cmv', 14],
                // 4. Despesas Operacionais Fixas (Loja)
                ['Energia Elétrica (Freezers e Loja)', 'Despesa', 'despesas_operacionais', 15],
                ['Aluguel, Condomínio e IPTU', 'Despesa', 'despesas_operacionais', 16],
                ['Água e Saneamento', 'Despesa', 'despesas_operacionais', 17],
                ['Internet, Sistemas e Servidores', 'Despesa', 'despesas_operacionais', 18],
                ['Folha, Diárias de Atendentes e Encargos', 'Despesa', 'despesas_operacionais', 19],
                ['Manutenção de Freezers, Ar e Equipamentos', 'Despesa', 'despesas_operacionais', 20],
                ['Material de Limpeza e Higiene', 'Despesa', 'despesas_operacionais', 21],
                ['Contador e Taxas de Alvará', 'Despesa', 'despesas_operacionais', 22],
                // 5. Despesas Comerciais e Logística
                ['Diárias e Taxas de Motoboy / Entregas', 'Despesa', 'despesas_vendas', 23],
                ['Combustível e Manutenção da Moto', 'Despesa', 'despesas_vendas', 24],
                ['Anúncios e Tráfego Pago (Instagram / Meta Ads)', 'Despesa', 'despesas_vendas', 25],
                ['Panfletos, Adesivos e Comunicação Visual', 'Despesa', 'despesas_vendas', 26],
                // 6. Despesas Financeiras
                ['Tarifas e Mensalidades Bancárias (Sicredi / Outros)', 'Despesa', 'despesas_financeiras', 27],
                ['Juros, Multas ou Parcelas de Empréstimo', 'Despesa', 'despesas_financeiras', 28],
                // 7. Investimentos (CAPEX)
                ['Compra de Freezers, Móveis e Equipamentos', 'Despesa', 'investimentos', 29],
                ['Reformas e Melhorias na Loja', 'Despesa', 'investimentos', 30],
                // 8 a 11. Sócios e Não Operacional
                ['Rendimentos dos Cofrinhos (Banco Icesoft / Reserva)', 'Receita', 'outras_receitas', 31],
                ['Despesas Eventuais / Perdas Avulsas', 'Despesa', 'nao_operacional', 32],
                ['Aporte dos Sócios / Injeção de Capital', 'Receita', 'aporte_capital', 33],
                ['Pró-Labore / Retirada dos Sócios (Wallace & Jaque)', 'Despesa', 'distribuicao_lucros', 34],
                // 12. Movimentação Interna
                ['Transferência / Fechamento / Repasse Maquininha', 'Receita', 'movimentacao_interna', 35]
            ];

            for (let cat of planoIcesoft) {
                await client.query(
                    "INSERT INTO fin_categorias (nome, tipo, dre_ref, ordem, ativa) VALUES ($1, $2, $3, $4, true)",
                    cat
                );
            }
        }

        // 4. Recria os Bancos e Cofrinhos Oficiais da Icesoft com os saldos do novo ciclo
        if (Array.isArray(bancos_iniciais) && bancos_iniciais.length > 0) {
            await client.query("DELETE FROM fin_contas_bancarias");
            for (let b of bancos_iniciais) {
                await client.query(
                    "INSERT INTO fin_contas_bancarias (nome, saldo_inicial) VALUES ($1, $2)",
                    [b.nome, parseFloat(b.saldo_inicial) || 0]
                );
            }
        }

        // 5. Salva a Data de Corte Oficial para blindar o Fluxo de Caixa e Resumo
        const corteFinal = data_corte || '2027-01-01';
        await client.query(`
            INSERT INTO configuracoes (chave, valor) VALUES ('fin_data_corte', $1)
            ON CONFLICT (chave) DO UPDATE SET valor = EXCLUDED.valor
        `, [corteFinal]);

        await client.query('COMMIT');
        res.json({ sucesso: true, data_corte: corteFinal });
    } catch (e) {
        if (client) await client.query('ROLLBACK');
        console.error("Erro na Virada de Ano:", e);
        res.status(500).json({ erro: "Erro ao executar a Virada de Ano" });
    } finally {
        if (client) client.release();
    }
});

// ==========================================
// 🎯 MÓDULO DE MARKETING & DISPAROS INTELIGENTES
// ==========================================

// 1. Salvar o registro de um disparo feito para não repetir depois
app.post('/api/marketing/registro', verificarToken, async (req, res) => {
    try {
        const { telefone, nome, campanha } = req.body;
        const telLimpo = String(telefone).replace(/\D/g, '');
        await pool.query(
            "INSERT INTO marketing_envios (telefone, cliente_nome, campanha) VALUES ($1, $2, $3)", 
            [telLimpo, nome, campanha]
        );
        res.status(201).json({ sucesso: true });
    } catch (e) {
        res.status(500).json({ erro: "Erro ao registrar disparo" });
    }
});

// 2. Rastrear o Lucro (ROI) e o Histórico de Disparos
app.get('/api/marketing/dashboard', verificarToken, async (req, res) => {
    try {
        // A) Pega todos os envios feitos e o tempo passado
        const enviosQuery = await pool.query("SELECT * FROM marketing_envios ORDER BY data_envio DESC");
        const envios = enviosQuery.rows;

        // B) Cruzamento Inteligente: Calcula as vendas feitas em até 48h APÓS o cliente receber a mensagem
        const roiQuery = await pool.query(`
            SELECT SUM(v.valor_total) as lucro_gerado, COUNT(v.id) as pedidos_gerados
            FROM vendas v
            JOIN marketing_envios m ON regexp_replace(v.cliente_telefone, '\\D', '', 'g') = m.telefone
            WHERE v.data_hora > m.data_envio 
            AND v.data_hora <= (m.data_envio + INTERVAL '48 hours')
            AND v.status NOT ILIKE '%cancelad%'
        `);

        res.json({
            historico: envios,
            kpis: {
                total_enviado: envios.length,
                pedidos_gerados: parseInt(roiQuery.rows[0].pedidos_gerados) || 0,
                lucro_gerado: parseFloat(roiQuery.rows[0].lucro_gerado) || 0
            }
        });
    } catch (e) {
        res.status(500).json({ erro: "Erro ao calcular ROI do marketing" });
    }
});

// ==========================================
// ⭐ RECEPÇÃO DE AVALIAÇÕES PÓS-VENDA
// ==========================================
app.post('/api/avaliacoes', async (req, res) => {
    try {
        // Desempacota os dados que o cliente mandou do Cardápio
        const { pedido_id, telefone, nota_cardapio, nota_pedido, observacao } = req.body;
        
        // Limpa o telefone para evitar duplicidades no banco
        const telLimpo = telefone ? String(telefone).replace(/\D/g, '') : null;

        // Salva direto no Banco de Dados
        await pool.query(
            `INSERT INTO avaliacoes (pedido_id, telefone, nota_cardapio, nota_pedido, observacao) 
             VALUES ($1, $2, $3, $4, $5)`,
            [pedido_id || null, telLimpo, nota_cardapio, nota_pedido, observacao || '']
        );
        
        console.log(`⭐ Nova Avaliação Recebida! Cardápio: ${nota_cardapio} | Pedido: ${nota_pedido}`);
        res.status(201).json({ sucesso: true });
        
    } catch (e) {
        console.error("❌ Erro ao salvar avaliação no banco:", e);
        res.status(500).json({ erro: "Erro interno ao salvar avaliação." });
    }
});

// ==========================================
// ⭐ LER AVALIAÇÕES PARA O DASHBOARD
// ==========================================
app.get('/api/avaliacoes', verificarToken, async (req, res) => {
    try {
        // Busca as notas e cruza com a tabela de vendas para pegar o Nome do Cliente e o Número do Pedido
        const query = `
            SELECT a.*, v.cliente_nome, v.numero_diario 
            FROM avaliacoes a
            LEFT JOIN vendas v ON a.pedido_id = v.id
            ORDER BY a.data_hora DESC
            LIMIT 100
        `;
        const resultado = await pool.query(query);
        res.json(resultado.rows);
    } catch (e) {
        console.error("Erro ao buscar avaliações:", e);
        res.status(500).json({ erro: "Erro ao buscar avaliações" });
    }
});

// ==========================================
// 🧹 MÓDULO FAXINEIRO: CANCELAMENTO AUTOMÁTICO DE PIX FANTASMA
// ==========================================
setInterval(async () => {
    try {
        // 1. Busca pedidos gerados no PIX há mais de 10 minutos que NÃO foram pagos (estão travados em Aguardando Pagamento)
        const queryFantasma = `
            SELECT id, itens, numero_diario FROM vendas 
            WHERE forma_pagamento ILIKE '%pix%' 
            AND status = 'Aguardando Pagamento'
            AND status NOT IN ('Pendente Delivery', 'A Preparar', 'Saiu p/ Entrega', 'Pronto para Retirada', 'Entregue', 'Concluída') 
            AND status NOT ILIKE '%cancelad%'
            AND data_hora <= NOW() - INTERVAL '10 minutes'
        `;
        const pedidosExpirados = await pool.query(queryFantasma);

        for (let pedido of pedidosExpirados.rows) {
            // 2. Altera o status no banco de dados para Cancelada
            await pool.query("UPDATE vendas SET status = 'Cancelada (Pix Expirado)' WHERE id = $1", [pedido.id]);
            
            // 3. MÁGICA: Devolve os ingredientes e produtos para o estoque para não dar furo no inventário!
            try {
                let itensComprados = typeof pedido.itens === 'string' ? JSON.parse(pedido.itens) : (pedido.itens || []);
                
                // A. Devolução de Matérias-Primas (Açaí, Leite Condensado, etc)
                let mapDevolucao = {};
                itensComprados.forEach(item => {
                    let qtdProduto = Number(item.quantidade) || 1;
                    if (item.insumos && Array.isArray(item.insumos)) {
                        item.insumos.forEach(ins => {
                            if (ins.id_insumo) {
                                if (!mapDevolucao[ins.id_insumo]) mapDevolucao[ins.id_insumo] = 0;
                                mapDevolucao[ins.id_insumo] += (Number(ins.qtd) * qtdProduto);
                            }
                        });
                    }
                });
                for (let id_insumo in mapDevolucao) {
                    await pool.query("UPDATE insumos SET estoque = estoque + $1 WHERE id = $2", [mapDevolucao[id_insumo], id_insumo]);
                }

                // B. Devolução de Produtos de Geladeira Simples
                const queryEstoque = await pool.query("SELECT id, nome, estoque FROM produtos");
                let produtosNoBanco = queryEstoque.rows;
                for (let item of itensComprados) {
                    let qtd = item.quantidade ? Number(item.quantidade) : 1;
                    let nomeBusca = (item.nome || item.produto_nome || item.nomeBase || "").replace(/([\u2700-\u27BF]|[\uE000-\uF8FF]|\uD83C[\uDC00-\uDFFF]|\uD83D[\uDC00-\uDFFF]|[\u2011-\u26FF]|\uD83E[\uDD10-\uDDFF])/g, '').toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").trim();
                    if (nomeBusca) {
                        let p = produtosNoBanco.find(prod => prod.nome.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").trim().includes(nomeBusca));
                        if (p && p.estoque !== null) {
                            await pool.query("UPDATE produtos SET estoque = estoque + $1, ativo = true WHERE id = $2", [qtd, p.id]);
                        }
                    }
                }
            } catch(errEstoque) { console.error("Erro ao devolver estoque do Pix Expirado:", errEstoque); }

            // 4. Atualiza o Kanban em silêncio (sem tocar a campainha de pedido novo)
            io.emit('status_pedido_atualizado', { 
                id: pedido.numero_diario || pedido.id, 
                cliente: 'Sistema (Faxina Pix)', 
                status: 'Cancelada (Pix Expirado)' 
            });
            console.log(`🧹 Faxina Icesoft: Pedido #${pedido.id} cancelado automaticamente (Pix não pago em 10 min). Estoque devolvido.`);
        }
    } catch (e) {
        console.error("Erro no Faxineiro de Pix:", e);
    }
}, 60 * 1000); // Executa esse bloco a cada 60 segundos exatos

// ==========================================
// 🛒 MOTOR DE RECUPERAÇÃO DE CARRINHO ABANDONADO (15 MIN + TRAVA 15 DIAS)
// ==========================================
app.post('/api/carrinhos/sincronizar', async (req, res) => {
    try {
        const { telefone, cliente_nome, itens, valor_total } = req.body;
        const telLimpo = String(telefone || '').replace(/\D/g, '').replace(/^55(?=\d{10,11}$)/, '');

        // 🛡️ Só aceita números brasileiros válidos (10 ou 11 dígitos) e rejeita números falsos repetidos
        if (!telLimpo || telLimpo.length < 10 || telLimpo.length > 11 || /^(\d)\1+$/.test(telLimpo)) {
            return res.json({ sucesso: false, motivo: 'Telefone inválido ou incompleto' });
        }

        const listaItens = Array.isArray(itens) ? itens : [];

        // Se o cliente esvaziou a sacola, cancela o rastreio silenciosamente
        if (listaItens.length === 0) {
            await pool.query(
                "UPDATE carrinhos_abandonados SET status = 'cancelado', atualizado_em = CURRENT_TIMESTAMP WHERE telefone = $1 AND status = 'ativo'",
                [telLimpo]
            );
            return res.json({ sucesso: true });
        }

        // Verifica se já existe um carrinho ativo para esse cliente
        const existente = await pool.query(
            "SELECT id FROM carrinhos_abandonados WHERE telefone = $1 AND status = 'ativo' ORDER BY id DESC LIMIT 1",
            [telLimpo]
        );

        if (existente.rows.length > 0) {
            await pool.query(
                `UPDATE carrinhos_abandonados 
                 SET cliente_nome = COALESCE(NULLIF($1, ''), cliente_nome),
                     itens = $2,
                     valor_total = $3,
                     atualizado_em = CURRENT_TIMESTAMP
                 WHERE id = $4`,
                [cliente_nome || '', JSON.stringify(listaItens), Number(valor_total) || 0, existente.rows[0].id]
            );
        } else {
            await pool.query(
                `INSERT INTO carrinhos_abandonados (telefone, cliente_nome, itens, valor_total, status)
                 VALUES ($1, $2, $3, $4, 'ativo')`,
                [telLimpo, cliente_nome || '', JSON.stringify(listaItens), Number(valor_total) || 0]
            );
        }

        res.json({ sucesso: true });
    } catch (e) {
        console.error("Erro ao sincronizar carrinho:", e);
        res.status(500).json({ erro: "Erro ao sincronizar carrinho" });
    }
});

// Função auxiliar: checa se a Icesoft está aberta agora no horário de Brasília
async function lojaEstaAbertaParaRecuperacao() {
    try {
        const resConf = await pool.query("SELECT chave, valor FROM configuracoes WHERE chave IN ('status_delivery', 'horarios_funcionamento_auto')");
        const conf = {};
        resConf.rows.forEach(r => conf[r.chave] = r.valor);

        if (String(conf.status_delivery || '').toLowerCase().trim() === 'fechado') return false;
        if (!conf.horarios_funcionamento_auto) return true;

        const horarios = JSON.parse(conf.horarios_funcionamento_auto);
        const agoraSP = new Date(new Date().toLocaleString('en-US', { timeZone: 'America/Sao_Paulo' }));
        const configHoje = horarios[agoraSP.getDay()];

        if (!configHoje || !configHoje.ativo || !configHoje.abre || !configHoje.fecha) return false;

        const horaAtualMin = agoraSP.getHours() * 60 + agoraSP.getMinutes();
        const [hAbre, mAbre] = configHoje.abre.split(':').map(Number);
        const [hFecha, mFecha] = configHoje.fecha.split(':').map(Number);
        const minAbre = hAbre * 60 + mAbre;
        const minFecha = hFecha * 60 + mFecha;

        if (minFecha < minAbre) {
            return (horaAtualMin >= minAbre || horaAtualMin <= minFecha);
        }
        return (horaAtualMin >= minAbre && horaAtualMin <= minFecha);
    } catch (e) {
        return false;
    }
}

let processandoRecuperacao = false; // 🔒 Impede que duas rodadas do robô rodem ao mesmo tempo

setInterval(async () => {
    if (processandoRecuperacao) return;
    processandoRecuperacao = true;

    try {
        const config = (await pool.query('SELECT * FROM integracoes_config LIMIT 1')).rows[0];

        // Só roda se a chavinha estiver ligada, o WhatsApp configurado e o texto preenchido
        if (!config || !config.rec_carrinho_ativo || !config.zap_url || !config.zap_key || !config.zap_instancia) return;
        if (!config.msg_carrinho_abandonado || config.msg_carrinho_abandonado.trim() === '') return;

        // Limpa carrinhos muito antigos (mais de 4 horas) para nunca mandar mensagem fora de hora
        await pool.query("UPDATE carrinhos_abandonados SET status = 'cancelado' WHERE status = 'ativo' AND atualizado_em < NOW() - INTERVAL '4 hours'");

        // Verifica se a loja está aberta antes de incomodar qualquer cliente
        const abertaAgora = await lojaEstaAbertaParaRecuperacao();
        if (!abertaAgora) {
            await pool.query("UPDATE carrinhos_abandonados SET status = 'cancelado' WHERE status = 'ativo' AND atualizado_em <= NOW() - INTERVAL '15 minutes'");
            return;
        }

        // Busca no máximo 5 carrinhos por minuto para manter ritmo humano no WhatsApp
        const abandonados = await pool.query(`
            SELECT * FROM carrinhos_abandonados
            WHERE status = 'ativo'
              AND atualizado_em <= NOW() - INTERVAL '15 minutes'
              AND atualizado_em >= NOW() - INTERVAL '4 hours'
            ORDER BY atualizado_em ASC
            LIMIT 5
        `);

        for (let cart of abandonados.rows) {
            // 1. Dupla checagem 100% dentro do banco (sem risco de fuso horário): comprou depois de montar o carrinho?
            const comprouDepois = await pool.query(`
                SELECT id FROM vendas
                WHERE regexp_replace(regexp_replace(COALESCE(cliente_telefone, ''), '\\D', '', 'g'), '^55(?=\\d{10,11}$)', '') = $1
                  AND data_hora >= (SELECT criado_em FROM carrinhos_abandonados WHERE id = $2)
                  AND status NOT ILIKE '%cancelad%'
                  AND status != 'Aguardando Pagamento'
                LIMIT 1
            `, [cart.telefone, cart.id]);

            if (comprouDepois.rows.length > 0) {
                await pool.query("UPDATE carrinhos_abandonados SET status = 'convertido' WHERE id = $1", [cart.id]);
                continue;
            }

            // 2. Trava Anti-Abuso: bloqueia se já recebeu recuperação nos últimos 15 dias
            const recebeuRecente = await pool.query(`
                SELECT id FROM carrinhos_abandonados
                WHERE telefone = $1
                  AND status = 'enviado'
                  AND enviado_em >= NOW() - INTERVAL '15 days'
                LIMIT 1
            `, [cart.telefone]);

            if (recebeuRecente.rows.length > 0) {
                await pool.query("UPDATE carrinhos_abandonados SET status = 'cancelado' WHERE id = $1", [cart.id]);
                console.log(`🛡️ Recuperação bloqueada (trava 15 dias): ${cart.telefone}`);
                continue;
            }

            // 3. Descobre o nome real do cliente (se não veio no carrinho, busca no histórico)
            let nomeCliente = cart.cliente_nome ? cart.cliente_nome.trim() : '';
            if (!nomeCliente) {
                const buscaNome = await pool.query(`
                    SELECT cliente_nome FROM vendas
                    WHERE regexp_replace(regexp_replace(COALESCE(cliente_telefone, ''), '\\D', '', 'g'), '^55(?=\\d{10,11}$)', '') = $1
                      AND cliente_nome IS NOT NULL AND TRIM(cliente_nome) != ''
                    ORDER BY id DESC LIMIT 1
                `, [cart.telefone]);
                if (buscaNome.rows.length > 0) nomeCliente = buscaNome.rows[0].cliente_nome;
            }
            const primeiroNome = nomeCliente ? nomeCliente.split(' ')[0] : 'Cliente';

            // 4. Monta a lista de itens e o valor total
            let itensArray = [];
            try { itensArray = typeof cart.itens === 'string' ? JSON.parse(cart.itens) : (cart.itens || []); } catch (e) {}
            const resumoItens = itensArray.map(i => `▪️ 1x ${String(i.nome || '').replace(/^Delivery:\s*/i, '')}`).join('\n');
            const totalFormatado = `R$ ${Number(cart.valor_total || 0).toFixed(2).replace('.', ',')}`;
            const cupomCodigo = (config.rec_carrinho_cupom || '').trim().toUpperCase();

            // 5. Substitui as variáveis mágicas no texto configurado no painel
            const textoFinal = config.msg_carrinho_abandonado
                .replace(/{nome}/g, primeiroNome)
                .replace(/{itens}/g, resumoItens)
                .replace(/{total}/g, totalFormatado)
                .replace(/{cupom}/g, cupomCodigo);

            // 6. Trava o registro como enviado antes do disparo para evitar mensagens duplicadas
            const travado = await pool.query(
                "UPDATE carrinhos_abandonados SET status = 'enviado', enviado_em = CURRENT_TIMESTAMP WHERE id = $1 AND status = 'ativo' RETURNING id",
                [cart.id]
            );
            if (travado.rows.length === 0) continue;

            // 7. Dispara um por vez com pausa de 6 segundos entre clientes (proteção anti-banimento)
            const telefoneZap = "55" + cart.telefone;
            const urlZap = config.zap_url.trim().replace(/\/$/, "");
            const instanciaURL = encodeURIComponent(config.zap_instancia.trim());

            try {
                const r = await fetch(`${urlZap}/message/sendText/${instanciaURL}`, {
                    method: 'POST',
                    headers: { 'apikey': config.zap_key.trim(), 'Content-Type': 'application/json' },
                    body: JSON.stringify({ number: telefoneZap, text: textoFinal })
                });

                if (r.ok) {
                    console.log(`🛒✅ Mensagem de recuperação enviada para ${primeiroNome} (${cart.telefone})!`);
                    const nomeCampanha = cupomCodigo ? `Recuperação Carrinho (${cupomCodigo})` : 'Recuperação Carrinho';
                    await pool.query(
                        "INSERT INTO marketing_envios (telefone, cliente_nome, campanha) VALUES ($1, $2, $3)",
                        [cart.telefone, nomeCliente || primeiroNome, nomeCampanha]
                    ).catch(() => null);
                } else {
                    console.log(`⚠️ Falha ao enviar recuperação para ${cart.telefone}`);
                }
            } catch (err) {
                console.log("⚠️ Erro de rede na recuperação de carrinho:", err.message);
            }

            // ⏱️ Pausa humana de 6 segundos antes do próximo cliente
            await new Promise(resolve => setTimeout(resolve, 6000));
        }
    } catch (e) {
        console.error("Erro no robô de recuperação de carrinho:", e);
    } finally {
        processandoRecuperacao = false;
    }
}, 60 * 1000);

// ==========================================
// 📡 RADAR DE RITMO DO DIA (PREVISÃO E CURVA ACUMULADA DE 5 EM 5 MIN)
// ==========================================
app.get('/api/relatorios/ritmo-hoje', verificarToken, async (req, res) => {
    try {
        const metrica = req.query.metrica === 'faturamento' ? 'faturamento' : 'pedidos';
        const canal = ['delivery', 'salao'].includes(req.query.canal) ? req.query.canal : 'todos';

        // 1. Descobre data e minuto exatos de AGORA no fuso de Brasília
        const agora = new Date();
        const partesSP = new Intl.DateTimeFormat('en-CA', {
            timeZone: 'America/Sao_Paulo',
            year: 'numeric',
            month: '2-digit',
            day: '2-digit',
            hour: '2-digit',
            minute: '2-digit',
            hour12: false
        }).formatToParts(agora);

        const getParte = (tipo) => partesSP.find(p => p.type === tipo)?.value || '00';
        const hojeStr = `${getParte('year')}-${getParte('month')}-${getParte('day')}`;
        const horaAgora = parseInt(getParte('hour'), 10) % 24;
        const minAgora = parseInt(getParte('minute'), 10);
        const agoraMinutos = horaAgora * 60 + minAgora;
        const dowHoje = new Date(`${hojeStr}T12:00:00Z`).getUTCDay();
        const nomesDias = ['Domingo', 'Segunda-feira', 'Terça-feira', 'Quarta-feira', 'Quinta-feira', 'Sexta-feira', 'Sábado'];

        const addDiasYMD = (ymd, delta) => {
            const d = new Date(`${ymd}T12:00:00Z`);
            d.setUTCDate(d.getUTCDate() + delta);
            return d.toISOString().slice(0, 10);
        };

        const formatarMinutos = (m) => {
            const h = Math.floor(m / 60);
            const min = m % 60;
            return `${String(h).padStart(2, '0')}:${String(min).padStart(2, '0')}`;
        };

        // 2. Calendário inteligente de feriados (Nacionais + Móveis + RJ + Quatis)
        const calcularPascoa = (ano) => {
            const a = ano % 19;
            const b = Math.floor(ano / 100);
            const c = ano % 100;
            const d = Math.floor(b / 4);
            const e = b % 4;
            const f = Math.floor((b + 8) / 25);
            const g = Math.floor((b - f + 1) / 3);
            const h = (19 * a + b - d - g + 15) % 30;
            const i = Math.floor(c / 4);
            const k = c % 4;
            const l = (32 + 2 * e + 2 * i - h - k) % 7;
            const m = Math.floor((a + 11 * h + 22 * l) / 451);
            const mes = Math.floor((h + l - 7 * m + 114) / 31);
            const dia = ((h + l - 7 * m + 114) % 31) + 1;
            return `${ano}-${String(mes).padStart(2, '0')}-${String(dia).padStart(2, '0')}`;
        };

        const cacheFeriadosAno = {};
        const ehFeriado = (ymd) => {
            const ano = parseInt(ymd.slice(0, 4), 10);
            if (!cacheFeriadosAno[ano]) {
                const pascoa = calcularPascoa(ano);
                const fixos = [
                    `${ano}-01-01`, // Ano Novo
                    `${ano}-04-21`, // Tiradentes
                    `${ano}-04-23`, // São Jorge (RJ)
                    `${ano}-05-01`, // Dia do Trabalho
                    `${ano}-09-07`, // Independência
                    `${ano}-10-12`, // N. Sra. Aparecida
                    `${ano}-11-02`, // Finados
                    `${ano}-11-15`, // Proclamação da República
                    `${ano}-11-20`, // Consciência Negra
                    `${ano}-11-25`, // Emancipação de Quatis
                    `${ano}-12-25`  // Natal
                ];
                const moveis = [
                    addDiasYMD(pascoa, -48), // Segunda de Carnaval
                    addDiasYMD(pascoa, -47), // Terça de Carnaval
                    addDiasYMD(pascoa, -2),  // Sexta-Feira Santa
                    pascoa,                  // Páscoa
                    addDiasYMD(pascoa, 60)   // Corpus Christi
                ];
                cacheFeriadosAno[ano] = new Set([...fixos, ...moveis]);
            }
            return cacheFeriadosAno[ano].has(ymd);
        };

        // 3. Funções matemáticas (Percentil / Mediana) e filtro de canal (igual ao Dashboard)
        const percentil = (arr, p) => {
            if (!arr || arr.length === 0) return 0;
            const ord = [...arr].sort((a, b) => a - b);
            if (ord.length === 1) return ord[0];
            const pos = (ord.length - 1) * p;
            const base = Math.floor(pos);
            const resto = pos - base;
            return ord[base + 1] !== undefined
                ? ord[base] + resto * (ord[base + 1] - ord[base])
                : ord[base];
        };

        const ehOrigemDelivery = (origem) => {
            const o = String(origem || 'Balcão').toLowerCase();
            return o.includes('delivery') || o.includes('ifood') || o.includes('aiqfome') ||
                   o.includes('whatsapp') || o.includes('cardápio') || o.includes('cardapio') || o.includes('online');
        };

        // 4. Busca 140 dias de vendas válidas em 1 consulta leve (cobre 8 semanas + calibragem + teste no passado)
        const dataInicioBusca = addDiasYMD(hojeStr, -140);
        const vendasRes = await pool.query(`
            SELECT
                TO_CHAR(data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo', 'YYYY-MM-DD') AS dia,
                (EXTRACT(HOUR FROM (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo'))::int * 60 +
                 EXTRACT(MINUTE FROM (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo'))::int) AS minuto_dia,
                valor_total,
                origem
            FROM vendas
            WHERE COALESCE(status, '') NOT ILIKE '%cancelad%'
              AND LOWER(TRIM(COALESCE(status, ''))) != 'aguardando pagamento'
              AND (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo')::date >= $1::date
              AND (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo')::date <= $2::date
        `, [dataInicioBusca, hojeStr]);

        // Agrupa as vendas por dia respeitando o canal escolhido
        const vendasPorDia = {};
        const diasComMovimentoGeral = new Set();

        vendasRes.rows.forEach(r => {
            diasComMovimentoGeral.add(r.dia);
            const isDel = ehOrigemDelivery(r.origem);
            if (canal === 'delivery' && !isDel) return;
            if (canal === 'salao' && isDel) return;

            if (!vendasPorDia[r.dia]) vendasPorDia[r.dia] = [];
            vendasPorDia[r.dia].push({
                minuto: parseInt(r.minuto_dia, 10) || 0,
                valor: metrica === 'faturamento' ? (parseFloat(r.valor_total) || 0) : 1
            });
        });

        const totalDoDia = (ymd) => (vendasPorDia[ymd] || []).reduce((acc, v) => acc + v.valor, 0);
        const acumuladoAte = (ymd, limiteMin) => (vendasPorDia[ymd] || []).reduce((acc, v) => v.minuto <= limiteMin ? acc + v.valor : acc, 0);

        // 5. Seleciona as últimas 8 ocorrências do mesmo dia da semana (pulando feriados e loja fechada)
        const buscarUltimasSemanas = (dataBase, limiteQtd = 8) => {
            const lista = [];
            const feriadosPulados = [];
            for (let sem = 1; sem <= 18 && lista.length < limiteQtd; sem++) {
                const d = addDiasYMD(dataBase, -7 * sem);
                if (d < dataInicioBusca) break;
                if (ehFeriado(d)) {
                    feriadosPulados.push(d);
                    continue;
                }
                if (!diasComMovimentoGeral.has(d)) continue; // Loja fechada
                lista.push(d);
            }
            return { lista, feriadosPulados };
        };

        const { lista: diasReferencia, feriadosPulados } = buscarUltimasSemanas(hojeStr, 8);

        // 6. Descobre janela de expediente (lê horários da loja + expande se houver venda fora do horário)
        let minInicio = 13 * 60; // Padrão 13:00
        let minFim = 23 * 60;    // Padrão 23:00
        try {
            const confHor = await pool.query("SELECT valor FROM configuracoes WHERE chave = 'horarios_funcionamento_auto' LIMIT 1");
            if (confHor.rows.length > 0 && confHor.rows[0].valor) {
                const horarios = JSON.parse(confHor.rows[0].valor);
                const cfgHoje = horarios[dowHoje];
                if (cfgHoje && cfgHoje.abre && cfgHoje.fecha) {
                    const [hA, mA] = cfgHoje.abre.split(':').map(Number);
                    const [hF, mF] = cfgHoje.fecha.split(':').map(Number);
                    if (!isNaN(hA) && !isNaN(mA)) minInicio = hA * 60 + mA;
                    if (!isNaN(hF) && !isNaN(mF)) {
                        const calcFim = hF * 60 + mF;
                        minFim = calcFim <= minInicio ? (23 * 60 + 55) : calcFim;
                    }
                }
            }
        } catch (e) {}

        // Ajusta a janela para não cortar nenhuma venda real dos dias comparados
        const diasJanela = [hojeStr, ...diasReferencia];
        let menorMinVenda = null;
        let maiorMinVenda = null;
        diasJanela.forEach(d => {
            (vendasPorDia[d] || []).forEach(v => {
                if (menorMinVenda === null || v.minuto < menorMinVenda) menorMinVenda = v.minuto;
                if (maiorMinVenda === null || v.minuto > maiorMinVenda) maiorMinVenda = v.minuto;
            });
        });
        if (menorMinVenda !== null && menorMinVenda < minInicio) minInicio = Math.max(0, menorMinVenda);
        if (maiorMinVenda !== null && maiorMinVenda > minFim) minFim = Math.min(1435, maiorMinVenda);

        minInicio = Math.floor(minInicio / 5) * 5;
        minFim = Math.min(1435, Math.ceil(minFim / 5) * 5);
        if (minFim <= minInicio) { minInicio = 13 * 60; minFim = 23 * 60; }

        // Gera a régua de 5 em 5 minutos
        const slots = [];
        for (let m = minInicio; m <= minFim; m += 5) {
            slots.push(m);
        }

        // Minuto de corte atual (arredondado de 5 em 5 min)
        const agoraSlot = Math.floor(agoraMinutos / 5) * 5;
        const antesDaAbertura = agoraSlot < minInicio;
        const minCorte = antesDaAbertura ? minInicio : Math.min(agoraSlot, minFim);

        // 7. Monta as curvas acumuladas de 5 em 5 minutos (Hoje, Mediana, Q1, Q3)
        const labels = [];
        const serieHoje = [];
        const serieMediana = [];
        const serieQ1 = [];
        const serieQ3 = [];

        slots.forEach(m => {
            labels.push(formatarMinutos(m));
            const valsRef = diasReferencia.map(d => acumuladoAte(d, m));
            serieMediana.push(Number(percentil(valsRef, 0.5).toFixed(2)));
            serieQ1.push(Number(percentil(valsRef, 0.25).toFixed(2)));
            serieQ3.push(Number(percentil(valsRef, 0.75).toFixed(2)));

            if (!antesDaAbertura && m <= minCorte) {
                serieHoje.push(Number(acumuladoAte(hojeStr, m).toFixed(2)));
            } else {
                serieHoje.push(null);
            }
        });

        // 8. Calibragem pelo "Pulso da Semana" (compara últimos 2 dias fechados com a mediana deles próprios)
        const calcularFatorSemana = (dataAlvo) => {
            const razoes = [];
            const diasUsados = [];
            for (let dBack = 1; dBack <= 6 && razoes.length < 2; dBack++) {
                const diaAnt = addDiasYMD(dataAlvo, -dBack);
                if (ehFeriado(diaAnt) || !diasComMovimentoGeral.has(diaAnt)) continue;
                const totalAnt = totalDoDia(diaAnt);
                const { lista: refsAnt } = buscarUltimasSemanas(diaAnt, 8);
                if (refsAnt.length < 2) continue;
                const medAnt = percentil(refsAnt.map(x => totalDoDia(x)), 0.5);
                if (medAnt > 0) {
                    const razao = Math.min(1.6, Math.max(0.4, totalAnt / medAnt));
                    razoes.push(razao);
                    diasUsados.push({
                        dia: diaAnt,
                        total: Number(totalAnt.toFixed(2)),
                        mediana: Number(medAnt.toFixed(2)),
                        pct: Math.round((totalAnt / medAnt - 1) * 100)
                    });
                }
            }
            if (razoes.length === 0) return { fator: 1, diasUsados };
            const mediaRazao = razoes.reduce((a, b) => a + b, 0) / razoes.length;
            const fatorLimitado = Math.min(1.35, Math.max(0.70, mediaRazao));
            return { fator: Number(fatorLimitado.toFixed(3)), diasUsados };
        };

        const pulsoSemana = calcularFatorSemana(hojeStr);
        const fatorSemana = pulsoSemana.fator;

        // 9. Projeção de fechamento com trava de segurança (blend suave)
        const calcularProjecao = (valAtual, medAteAgora, medFinal, fatorSem) => {
            const baseSemana = medFinal * fatorSem;
            if (medFinal <= 0) return valAtual;
            const progresso = medAteAgora / medFinal;

            // Trava de segurança: nos primeiros 12% do volume esperado, não multiplica 1 ou 2 pedidos cegamente
            let pesoHoje = 0;
            if (progresso >= 0.99) {
                pesoHoje = 1;
            } else if (progresso > 0.12) {
                pesoHoje = Math.min(0.85, ((progresso - 0.12) / 0.88) * 0.85);
            }

            const estProporcionalBruta = medAteAgora > 0 ? (valAtual / progresso) : baseSemana;
            const estProporcional = Math.min(medFinal * 2.2, Math.max(medFinal * 0.4, estProporcionalBruta));
            const estAditiva = valAtual + Math.max(0, (medFinal - medAteAgora) * fatorSem);
            const ritmoHoje = (estProporcional * 0.5) + (estAditiva * 0.5);

            const proj = (baseSemana * (1 - pesoHoje)) + (ritmoHoje * pesoHoje);
            return Math.max(valAtual, proj);
        };

        const valorHojeAtual = antesDaAbertura ? 0 : acumuladoAte(hojeStr, minCorte);
        const medianaAteAgora = percentil(diasReferencia.map(d => acumuladoAte(d, minCorte)), 0.5);
        const q1AteAgora = percentil(diasReferencia.map(d => acumuladoAte(d, minCorte)), 0.25);
        const q3AteAgora = percentil(diasReferencia.map(d => acumuladoAte(d, minCorte)), 0.75);
        const medianaFinal = serieMediana[serieMediana.length - 1] || 0;
        const q1Final = serieQ1[serieQ1.length - 1] || 0;
        const q3Final = serieQ3[serieQ3.length - 1] || 0;

        const projecaoFinal = calcularProjecao(valorHojeAtual, medianaAteAgora, medianaFinal, fatorSemana);

        // Curva pontilhada de projeção de agora até o fechamento
        const serieProjecao = slots.map((m, idx) => {
            if (antesDaAbertura) {
                return Number((serieMediana[idx] * fatorSemana).toFixed(2));
            }
            if (m < minCorte) return null;
            if (m === minCorte) return Number(valorHojeAtual.toFixed(2));
            const restanteMediana = Math.max(0, medianaFinal - medianaAteAgora);
            const avancoMediana = Math.max(0, serieMediana[idx] - medianaAteAgora);
            const frac = restanteMediana > 0
                ? avancoMediana / restanteMediana
                : (m - minCorte) / Math.max(1, minFim - minCorte);
            const pontoProj = valorHojeAtual + frac * Math.max(0, projecaoFinal - valorHojeAtual);
            return Number(pontoProj.toFixed(2));
        });

        // 10. Teste de precisão no passado (Backtest honesto na metade do expediente)
        const minMeioExpediente = Math.floor((minInicio + minFim) / 2);
        let somaErroMetodo = 0;
        let somaErroMediana = 0;
        let qtdTestes = 0;

        diasReferencia.forEach(diaPassado => {
            const { lista: refsPassado } = buscarUltimasSemanas(diaPassado, 8);
            if (refsPassado.length < 3) return;
            const realFinal = totalDoDia(diaPassado);
            const realMeio = acumuladoAte(diaPassado, minMeioExpediente);
            const medFinalAnt = percentil(refsPassado.map(x => totalDoDia(x)), 0.5);
            const medMeioAnt = percentil(refsPassado.map(x => acumuladoAte(x, minMeioExpediente)), 0.5);
            const { fator: fatorAnt } = calcularFatorSemana(diaPassado);
            const prevMetodo = calcularProjecao(realMeio, medMeioAnt, medFinalAnt, fatorAnt);

            somaErroMetodo += Math.abs(prevMetodo - realFinal);
            somaErroMediana += Math.abs(medFinalAnt - realFinal);
            qtdTestes++;
        });

        // 11. Pulso do Cardápio Digital (Visitantes únicos hoje até agora vs. mediana das 8 semanas)
        const datasFunil = [hojeStr, ...diasReferencia];
        const funilRes = await pool.query(`
            SELECT
                TO_CHAR(data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo', 'YYYY-MM-DD') AS dia,
                sessao_id,
                MIN(
                    EXTRACT(HOUR FROM (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo'))::int * 60 +
                    EXTRACT(MINUTE FROM (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo'))::int
                ) AS primeiro_minuto
            FROM funil_eventos
            WHERE evento = 'Visitou o Cardápio'
              AND sessao_id IS NOT NULL
              AND (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo')::date = ANY($1::date[])
            GROUP BY dia, sessao_id
        `, [datasFunil]);

        const visitasPorDia = {};
        funilRes.rows.forEach(r => {
            if (!visitasPorDia[r.dia]) visitasPorDia[r.dia] = [];
            visitasPorDia[r.dia].push(parseInt(r.primeiro_minuto, 10) || 0);
        });

        const contarVisitasAte = (d, lim) => (visitasPorDia[d] || []).filter(m => m <= lim).length;
        const visitasHojeAteAgora = contarVisitasAte(hojeStr, minCorte);
        const visitasMedianaAteAgora = Math.round(percentil(diasReferencia.map(d => contarVisitasAte(d, minCorte)), 0.5));

        // 12. Diagnóstico prático para decisão durante o expediente
        let statusRitmo = 'normal';
        let tituloDiagnostico = `Ritmo dentro do normal para ${nomesDias[dowHoje]}`;
        let textoDiagnostico = 'O movimento acumulado está dentro da faixa habitual das últimas 8 semanas.';

        if (antesDaAbertura) {
            statusRitmo = 'aguardando';
            tituloDiagnostico = `Aguardando início do movimento (${formatarMinutos(minInicio)})`;
            textoDiagnostico = 'A projeção inicial usa a mediana das últimas 8 semanas calibrada pelo pulso dos últimos dias.';
        } else if (valorHojeAtual > q3AteAgora && valorHojeAtual > 0) {
            statusRitmo = 'acima';
            tituloDiagnostico = 'Ritmo acelerado — acima da faixa normal';
            textoDiagnostico = 'Dia quente! Vale antecipar reposição de açaí, frutas, cremes e embalagens antes do pico.';
        } else if (valorHojeAtual < q1AteAgora && medianaAteAgora > 0) {
            statusRitmo = 'abaixo';
            if (visitasMedianaAteAgora >= 5 && visitasHojeAteAgora >= visitasMedianaAteAgora * 0.95) {
                tituloDiagnostico = 'Cardápio com visitas, mas vendas abaixo do normal';
                textoDiagnostico = 'Tem cliente olhando o cardápio sem fechar pedido. Vale revisar tempo de entrega ou soltar um cupom relâmpago.';
            } else {
                tituloDiagnostico = 'Movimento abaixo da faixa normal';
                textoDiagnostico = 'Bom momento para postar um Story de desejo ou ativar uma ação rápida no WhatsApp para aquecer o caixa.';
            }
        }

        // 13. Tabela de transparência dos dias que entraram na conta
        const tabelaDias = diasReferencia.map(d => ({
            data: d.split('-').reverse().slice(0, 2).join('/'),
            data_iso: d,
            ate_agora: Number(acumuladoAte(d, minCorte).toFixed(2)),
            total_dia: Number(totalDoDia(d).toFixed(2))
        }));

        res.json({
            metrica,
            canal,
            hoje: hojeStr,
            dia_semana: nomesDias[dowHoje],
            eh_feriado_hoje: ehFeriado(hojeStr),
            hora_atual: formatarMinutos(agoraMinutos),
            hora_corte: formatarMinutos(minCorte),
            antes_da_abertura: antesDaAbertura,
            janela: { inicio: formatarMinutos(minInicio), fim: formatarMinutos(minFim) },
            resumo: {
                hoje_atual: Number(valorHojeAtual.toFixed(2)),
                mediana_ate_agora: Number(medianaAteAgora.toFixed(2)),
                q1_ate_agora: Number(q1AteAgora.toFixed(2)),
                q3_ate_agora: Number(q3AteAgora.toFixed(2)),
                projecao_final: Number(projecaoFinal.toFixed(2)),
                mediana_final: Number(medianaFinal.toFixed(2)),
                q1_final: Number(q1Final.toFixed(2)),
                q3_final: Number(q3Final.toFixed(2)),
                variacao_vs_mediana_pct: medianaAteAgora > 0
                    ? Math.round(((valorHojeAtual - medianaAteAgora) / medianaAteAgora) * 100)
                    : 0
            },
            pulso_semana: {
                fator: fatorSemana,
                variacao_pct: Math.round((fatorSemana - 1) * 100),
                dias_usados: pulsoSemana.diasUsados
            },
            backtest: {
                dias_testados: qtdTestes,
                erro_metodo: qtdTestes > 0 ? Number((somaErroMetodo / qtdTestes).toFixed(1)) : null,
                erro_mediana: qtdTestes > 0 ? Number((somaErroMediana / qtdTestes).toFixed(1)) : null
            },
            pulso_cardapio: {
                visitas_hoje: visitasHojeAteAgora,
                visitas_mediana: visitasMedianaAteAgora
            },
            diagnostico: {
                status: statusRitmo,
                titulo: tituloDiagnostico,
                texto: textoDiagnostico
            },
            grafico: {
                labels,
                hoje: serieHoje,
                mediana: serieMediana,
                q1: serieQ1,
                q3: serieQ3,
                projecao: serieProjecao
            },
            tabela_dias: tabelaDias,
            feriados_pulados: feriadosPulados.map(d => d.split('-').reverse().slice(0, 2).join('/'))
        });
    } catch (e) {
        console.error("Erro no Radar de Ritmo:", e);
        res.status(500).json({ erro: "Erro ao calcular o radar de ritmo do dia." });
    }
});

// ==========================================
// 🌦️ TERMÔMETRO LOCAL (QUATIS / PORTO REAL) COM CACHE DE 30 MIN
// ==========================================
let cacheClimaLocal = { dados: null, expiraEm: 0 };

app.get('/api/clima', async (req, res) => {
    try {
        if (cacheClimaLocal.dados && Date.now() < cacheClimaLocal.expiraEm) {
            return res.json(cacheClimaLocal.dados);
        }

        // Coordenadas centrais entre Quatis e Porto Real - RJ (Open-Meteo gratuito, sem API key)
        const url = 'https://api.open-meteo.com/v1/forecast?latitude=-22.4067&longitude=-44.2581&current=temperature_2m,weather_code&timezone=America%2FSao_Paulo';
        const resp = await fetch(url);
        const json = await resp.json();

        const temp = Number(json?.current?.temperature_2m);
        const codigo = Number(json?.current?.weather_code || 0);
        const chovendo = (codigo >= 51 && codigo <= 67) || (codigo >= 80 && codigo <= 99);

        let perfil = 'normal';
        if (!isNaN(temp)) {
            if (temp >= 28 && !chovendo) perfil = 'calor';
            else if (temp <= 22 || chovendo) perfil = 'frio_chuva';
        }

        const resultado = {
            temperatura: isNaN(temp) ? null : Math.round(temp),
            chovendo,
            perfil
        };

        cacheClimaLocal = { dados: resultado, expiraEm: Date.now() + 30 * 60 * 1000 };
        res.json(resultado);
    } catch (e) {
        res.json({ temperatura: null, chovendo: false, perfil: 'normal' });
    }
});

// ==========================================
// 📊 PAINEL SEMANAL DE VALIDAÇÃO (KPIs DO DELIVERY 2027)
// ==========================================
app.get('/api/relatorios/kpis-delivery-semanal', verificarToken, async (req, res) => {
    try {
        const dias = Math.min(90, Math.max(1, parseInt(req.query.dias, 10) || 7));

        const hojeRes = await pool.query(`SELECT (CURRENT_TIMESTAMP AT TIME ZONE 'America/Sao_Paulo')::date AS hoje`);
        const hoje = hojeRes.rows[0].hoje;

        const calcularPeriodo = async (offsetInicioDias, offsetFimDias) => {
            // 1. Sessões únicas que abriram o cardápio online
            const sessoesRes = await pool.query(`
                SELECT COUNT(DISTINCT sessao_id) AS total
                FROM funil_eventos
                WHERE evento = 'Visitou o Cardápio'
                  AND sessao_id IS NOT NULL
                  AND (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo')::date BETWEEN ($1::date - $2::int) AND ($1::date - $3::int)
            `, [hoje, offsetInicioDias, offsetFimDias]);
            const sessoes = parseInt(sessoesRes.rows[0]?.total, 10) || 0;

            // 2. Vendas do período (Site Próprio, Marketplaces, WhatsApp e Pix Online)
            const vendasRes = await pool.query(`
                SELECT
                    COUNT(*) FILTER (
                        WHERE status NOT ILIKE '%cancelad%'
                          AND LOWER(TRIM(COALESCE(status, ''))) != 'aguardando pagamento'
                          AND (origem = 'Delivery' OR origem = 'Balcão (App)' OR origem ILIKE '%Cardápio%' OR origem ILIKE '%Online%')
                    ) AS pedidos_site,
                    COALESCE(SUM(valor_total) FILTER (
                        WHERE status NOT ILIKE '%cancelad%'
                          AND LOWER(TRIM(COALESCE(status, ''))) != 'aguardando pagamento'
                          AND (origem = 'Delivery' OR origem = 'Balcão (App)' OR origem ILIKE '%Cardápio%' OR origem ILIKE '%Online%')
                    ), 0) AS faturamento_site,
                    COUNT(*) FILTER (
                        WHERE status NOT ILIKE '%cancelad%'
                          AND LOWER(TRIM(COALESCE(status, ''))) != 'aguardando pagamento'
                          AND (origem ILIKE '%iFood%' OR origem ILIKE '%Aiqfome%' OR origem ILIKE '%99Food%' OR origem ILIKE '%Keeta%')
                    ) AS pedidos_marketplaces,
                    COUNT(*) FILTER (
                        WHERE status NOT ILIKE '%cancelad%'
                          AND LOWER(TRIM(COALESCE(status, ''))) != 'aguardando pagamento'
                          AND origem ILIKE '%WhatsApp%'
                    ) AS pedidos_whatsapp,
                    COUNT(*) FILTER (
                        WHERE transacao_id IS NOT NULL AND TRIM(transacao_id) != '' AND forma_pagamento ILIKE '%pix%'
                    ) AS pix_iniciados,
                    COUNT(*) FILTER (
                        WHERE transacao_id IS NOT NULL AND TRIM(transacao_id) != '' AND forma_pagamento ILIKE '%pix%'
                          AND status NOT ILIKE '%cancelad%'
                          AND LOWER(TRIM(COALESCE(status, ''))) != 'aguardando pagamento'
                    ) AS pix_confirmados
                FROM vendas
                WHERE (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo')::date BETWEEN ($1::date - $2::int) AND ($1::date - $3::int)
            `, [hoje, offsetInicioDias, offsetFimDias]);

            const v = vendasRes.rows[0] || {};
            const pedidosSite = parseInt(v.pedidos_site, 10) || 0;
            const faturamentoSite = parseFloat(v.faturamento_site) || 0;
            const pedidosMarketplaces = parseInt(v.pedidos_marketplaces, 10) || 0;
            const pedidosWhatsapp = parseInt(v.pedidos_whatsapp, 10) || 0;
            const deliveryTotal = pedidosSite + pedidosMarketplaces + pedidosWhatsapp;
            const pixIniciados = parseInt(v.pix_iniciados, 10) || 0;
            const pixConfirmados = parseInt(v.pix_confirmados, 10) || 0;

            return {
                sessoes,
                pedidos_site: pedidosSite,
                faturamento_site: Number(faturamentoSite.toFixed(2)),
                cvr_pct: sessoes > 0 ? Number(((pedidosSite / sessoes) * 100).toFixed(1)) : 0,
                ticket_medio_site: pedidosSite > 0 ? Number((faturamentoSite / pedidosSite).toFixed(2)) : 0,
                pedidos_marketplaces: pedidosMarketplaces,
                pedidos_whatsapp: pedidosWhatsapp,
                delivery_total: deliveryTotal,
                fatia_canal_proprio_pct: deliveryTotal > 0 ? Number(((pedidosSite / deliveryTotal) * 100).toFixed(1)) : 0,
                pix_iniciados: pixIniciados,
                pix_confirmados: pixConfirmados,
                taxa_pix_pct: pixIniciados > 0 ? Number(((pixConfirmados / pixIniciados) * 100).toFixed(1)) : null
            };
        };

        const atual = await calcularPeriodo(dias - 1, 0);
        const anterior = await calcularPeriodo((dias * 2) - 1, dias);

        // 3. Recompra em 30 dias (Clientes com >= 2 pedidos nos últimos 30 dias / Base ativa de 30 dias)
        const recompraRes = await pool.query(`
            WITH clientes_30d AS (
                SELECT
                    regexp_replace(regexp_replace(COALESCE(cliente_telefone, ''), '\\D', '', 'g'), '^55(?=\\d{10,11}$)', '') AS tel,
                    COUNT(*) AS qtd_pedidos
                FROM vendas
                WHERE status NOT ILIKE '%cancelad%'
                  AND LOWER(TRIM(COALESCE(status, ''))) != 'aguardando pagamento'
                  AND cliente_telefone IS NOT NULL AND TRIM(cliente_telefone) != ''
                  AND (data_hora AT TIME ZONE 'UTC' AT TIME ZONE 'America/Sao_Paulo')::date >= ($1::date - 29)
                GROUP BY tel
                HAVING regexp_replace(regexp_replace(COALESCE(cliente_telefone, ''), '\\D', '', 'g'), '^55(?=\\d{10,11}$)', '') != ''
            )
            SELECT
                COUNT(*) AS base_ativa,
                COUNT(*) FILTER (WHERE qtd_pedidos >= 2) AS recorrentes
            FROM clientes_30d
        `, [hoje]);

        const baseAtiva30d = parseInt(recompraRes.rows[0]?.base_ativa, 10) || 0;
        const recorrentes30d = parseInt(recompraRes.rows[0]?.recorrentes, 10) || 0;
        const recompra30dPct = baseAtiva30d > 0 ? Number(((recorrentes30d / baseAtiva30d) * 100).toFixed(1)) : 0;

        res.json({
            dias,
            atual,
            anterior,
            recompra_30d: {
                base_ativa: baseAtiva30d,
                recorrentes: recorrentes30d,
                taxa_pct: recompra30dPct
            }
        });
    } catch (e) {
        console.error("Erro ao calcular KPIs semanais do Delivery:", e);
        res.status(500).json({ erro: "Erro ao calcular KPIs semanais do Delivery." });
    }
});

const PORTA = process.env.PORT || 3000;
server.listen(PORTA, () => console.log(`🚀 Servidor Icesoft v5.0 (com WebSockets) na porta ${PORTA}!`));
