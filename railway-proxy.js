const express = require('express');
const WebSocket = require('ws');
const fetch = require('node-fetch');
const cors = require('cors');
const helmet = require('helmet');
const compression = require('compression');
const crypto = require('crypto');

// ======================
// CONFIGURASI RAILWAY
// ======================

// Railway akan memberikan domain otomatis
const RAILWAY_PUBLIC_DOMAIN = process.env.RAILWAY_PUBLIC_DOMAIN || 
                              `${process.env.RAILWAY_PROJECT_NAME || 'railway-vpn5'}.up.railway.app`;

// Configuration
const CONFIG = {
  SERVICE_NAME: process.env.SERVICE_NAME || "railway-vpn5",
  DOMAIN: process.env.APP_DOMAIN || RAILWAY_PUBLIC_DOMAIN,
  PORT: process.env.PORT || 3000,
  PROXY_BANK_URL: process.env.PROXY_BANK_URL || "https://raw.githubusercontent.com/FoolVPN-ID/Nautica/refs/heads/main/proxyList.txt",
  KV_PROXY_URL: "https://raw.githubusercontent.com/FoolVPN-ID/Nautica/refs/heads/main/kvProxyList.json",
  CONVERTER_URL: "https://api.foolvpn.me/convert",
  HEALTH_CHECK_API: "https://id1.foolvpn.me/api/v1/check",
  PROXY_PER_PAGE: 20,
  PORTS: [443, 80],
  PROTOCOLS: ["trojan", "vless", "ss"]
};

console.log("🚀 Railway Proxy Server Configuration:");
console.log("====================================");
console.log(`Service Name: ${CONFIG.SERVICE_NAME}`);
console.log(`Domain: ${CONFIG.DOMAIN}`);
console.log(`Port: ${CONFIG.PORT}`);
console.log(`Proxy Source: ${CONFIG.PROXY_BANK_URL}`);
console.log("====================================\n");

// Global cache
let cachedProxyList = [];
let lastFetchTime = 0;
const CACHE_DURATION = 5 * 60 * 1000; // 5 menit

// ======================
// INITIALIZE APP
// ======================
const app = express();
const server = require('http').createServer(app);
const wss = new WebSocket.Server({ server, path: '/ws' });

// Middleware
app.use(helmet({
  contentSecurityPolicy: false, // Nonaktifkan CSP untuk fleksibilitas
}));
app.use(cors({
  origin: '*',
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(compression());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// ======================
// UTILITY FUNCTIONS
// ======================

function generateUUID() {
  return crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(16).toString('hex');
}

function getFlagEmoji(countryCode) {
  if (!countryCode || countryCode === 'Unknown') return '🏳️';
  
  try {
    const codePoints = countryCode.toUpperCase().split('')
      .map(char => 127397 + char.charCodeAt(0));
    return String.fromCodePoint(...codePoints);
  } catch {
    return '🏳️';
  }
}

async function fetchWithTimeout(url, timeout = 10000) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeout);
  
  try {
    const response = await fetch(url, { signal: controller.signal });
    clearTimeout(timeoutId);
    return response;
  } catch (error) {
    clearTimeout(timeoutId);
    throw error;
  }
}

async function getProxyList(forceRefresh = false) {
  const now = Date.now();
  
  // Return cached data if still valid
  if (!forceRefresh && cachedProxyList.length > 0 && (now - lastFetchTime) < CACHE_DURATION) {
    return cachedProxyList;
  }
  
  try {
    console.log(`📥 Fetching proxy list from: ${CONFIG.PROXY_BANK_URL}`);
    const response = await fetchWithTimeout(CONFIG.PROXY_BANK_URL);
    
    if (!response.ok) {
      throw new Error(`Failed to fetch proxy list: ${response.status} ${response.statusText}`);
    }
    
    const text = await response.text();
    const lines = text.trim().split('\n').filter(line => line.trim());
    
    cachedProxyList = lines.map((line, index) => {
      const parts = line.split(',');
      return {
        id: index + 1,
        ip: parts[0]?.trim() || 'Unknown',
        port: parts[1]?.trim() || 'Unknown',
        country: parts[2]?.trim() || 'Unknown',
        org: parts[3]?.trim() || 'Unknown Organization',
        raw: line
      };
    });
    
    lastFetchTime = now;
    console.log(`✅ Loaded ${cachedProxyList.length} proxies`);
    return cachedProxyList;
  } catch (error) {
    console.error('❌ Error fetching proxy list:', error.message);
    // Return cached data if available
    return cachedProxyList.length > 0 ? cachedProxyList : [];
  }
}

// ======================
// GENERATE CONFIGURATIONS
// ======================

function generateVlessConfig(proxy, uuid, hostname, port, isTLS = true) {
  const protocol = isTLS ? 'tls' : 'none';
  const sni = isTLS ? hostname : '';
  
  const params = new URLSearchParams({
    type: 'ws',
    security: protocol,
    host: hostname,
    path: `/${proxy.ip}-${proxy.port}`,
    sni: sni,
    fp: 'chrome',
    alpn: 'h2,http/1.1'
  });
  
  return `vless://${uuid}@${hostname}:${port}?${params.toString()}#${encodeURIComponent(`${proxy.country} - ${proxy.org}`)}`;
}

function generateTrojanConfig(proxy, uuid, hostname, port, isTLS = true) {
  const protocol = isTLS ? 'tls' : 'none';
  const sni = isTLS ? hostname : '';
  
  const params = new URLSearchParams({
    type: 'ws',
    security: protocol,
    host: hostname,
    path: `/${proxy.ip}-${proxy.port}`,
    sni: sni
  });
  
  return `trojan://${uuid}@${hostname}:${port}?${params.toString()}#${encodeURIComponent(`${proxy.country} - ${proxy.org}`)}`;
}

function generateSSConfig(proxy, uuid, hostname, port, isTLS = true) {
  const password = Buffer.from(`none:${uuid}`).toString('base64');
  const plugin = `v2ray-plugin;mode=websocket;host=${hostname};path=/${proxy.ip}-${proxy.port}${isTLS ? ';tls' : ''}`;
  
  return `ss://${password}@${hostname}:${port}/?plugin=${encodeURIComponent(plugin)}#${encodeURIComponent(`${proxy.country} - ${proxy.org}`)}`;
}

// ======================
// HTTP ROUTES
// ======================

// Home page
app.get('/', (req, res) => {
  res.redirect('/sub/0');
});

// Status endpoint
app.get('/status', (req, res) => {
  res.json({
    status: 'online',
    service: CONFIG.SERVICE_NAME,
    domain: CONFIG.DOMAIN,
    proxies: cachedProxyList.length,
    uptime: process.uptime(),
    timestamp: new Date().toISOString(),
    environment: process.env.NODE_ENV || 'development'
  });
});

// Subscription page
app.get('/sub/:page?', async (req, res) => {
  try {
    const page = Math.max(0, parseInt(req.params.page) || 0);
    const countryFilter = req.query.cc?.split(',').filter(Boolean);
    const hostname = req.get('host') || CONFIG.DOMAIN;
    
    // Get proxy list
    const allProxies = await getProxyList();
    
    // Apply filters
    let filteredProxies = [...allProxies];
    if (countryFilter && countryFilter.length > 0) {
      filteredProxies = filteredProxies.filter(p => 
        countryFilter.some(cc => p.country.toLowerCase() === cc.toLowerCase())
      );
    }
    
    // Pagination
    const startIdx = page * CONFIG.PROXY_PER_PAGE;
    const endIdx = startIdx + CONFIG.PROXY_PER_PAGE;
    const pageProxies = filteredProxies.slice(startIdx, endIdx);
    const totalPages = Math.ceil(filteredProxies.length / CONFIG.PROXY_PER_PAGE);
    
    // Generate HTML
    const html = generateSubscriptionPage(pageProxies, page, totalPages, hostname, countryFilter);
    
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(html);
  } catch (error) {
    console.error('Error in /sub route:', error);
    res.status(500).send(`Error: ${error.message}`);
  }
});

// API: Subscription in various formats
app.get('/api/v1/sub', async (req, res) => {
  try {
    const format = req.query.format || 'raw';
    const limit = Math.min(parseInt(req.query.limit) || 50, 100);
    const countries = req.query.cc?.split(',').filter(Boolean);
    const hostname = req.get('host') || CONFIG.DOMAIN;
    
    const allProxies = await getProxyList();
    let selectedProxies = [...allProxies];
    
    if (countries && countries.length > 0) {
      selectedProxies = selectedProxies.filter(p =>
        countries.some(cc => p.country.toLowerCase() === cc.toLowerCase())
      );
    }
    
    // Shuffle and limit
    selectedProxies = selectedProxies
      .sort(() => Math.random() - 0.5)
      .slice(0, limit);
    
    const uuid = generateUUID();
    const configs = [];
    
    for (const proxy of selectedProxies) {
      // Generate for each protocol and port
      for (const port of CONFIG.PORTS) {
        const isTLS = port === 443;
        
        // VLESS
        configs.push(generateVlessConfig(proxy, uuid, hostname, port, isTLS));
        
        // Trojan
        configs.push(generateTrojanConfig(proxy, uuid, hostname, port, isTLS));
        
        // Shadowsocks
        configs.push(generateSSConfig(proxy, uuid, hostname, port, isTLS));
      }
    }
    
    let output = configs.join('\n');
    
    // Convert to other formats if requested
    if (['clash', 'sfa', 'bfr'].includes(format)) {
      try {
        const converterRes = await fetch(CONFIG.CONVERTER_URL, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            url: configs.join(','),
            format: format,
            template: 'cf'
          })
        });
        
        if (converterRes.ok) {
          output = await converterRes.text();
        }
      } catch (converterError) {
        console.error('Converter error:', converterError);
        // Fallback to raw format
      }
    }
    
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(output);
  } catch (error) {
    console.error('Error in API /sub:', error);
    res.status(500).send(`Error: ${error.message}`);
  }
});

// API: Check proxy health
app.get('/check', async (req, res) => {
  try {
    const target = req.query.target;
    if (!target) {
      return res.status(400).json({ error: 'Missing target parameter' });
    }
    
    const [ip, port = '443'] = target.split(':');
    
    // Simple TCP check (timeout after 3 seconds)
    const result = await tcpHealthCheck(ip, parseInt(port));
    
    res.json({
      ip: ip,
      port: port,
      alive: result.alive,
      delay: result.delay,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// API: Get client IP
app.get('/api/v1/myip', (req, res) => {
  const ip = req.headers['x-forwarded-for']?.split(',')[0] || 
             req.headers['x-real-ip'] || 
             req.connection.remoteAddress;
  
  res.json({
    ip: ip,
    hostname: req.get('host'),
    userAgent: req.get('user-agent'),
    country: req.headers['cf-ipcountry'] || 'unknown',
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    timestamp: new Date().toISOString()
  });
});

// API: Refresh proxy list
app.post('/api/v1/refresh', async (req, res) => {
  try {
    const oldCount = cachedProxyList.length;
    await getProxyList(true); // Force refresh
    const newCount = cachedProxyList.length;
    
    res.json({
      success: true,
      message: `Proxy list refreshed: ${oldCount} → ${newCount}`,
      count: newCount,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ======================
// HELPER FUNCTIONS
// ======================

function generateSubscriptionPage(proxies, currentPage, totalPages, hostname, countryFilter) {
  const flagEmoji = countryFilter?.[0] ? getFlagEmoji(countryFilter[0]) : '🌍';
  
  let html = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>${CONFIG.SERVICE_NAME} - Railway Proxy</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <style>
        body { font-family: 'Segoe UI', system-ui, sans-serif; }
        .copy-btn:hover { transform: scale(1.05); }
        .proxy-card { transition: all 0.3s ease; }
        .proxy-card:hover { transform: translateY(-2px); box-shadow: 0 10px 25px rgba(0,0,0,0.1); }
    </style>
</head>
<body class="bg-gradient-to-br from-gray-50 to-blue-50 min-h-screen">
<div class="container mx-auto px-4 py-8">
    
    <!-- Header -->
    <header class="text-center mb-10">
        <h1 class="text-4xl font-bold text-gray-800 mb-2">
            <i class="fas fa-server text-blue-500 mr-3"></i>${CONFIG.SERVICE_NAME}
        </h1>
        <p class="text-gray-600 mb-4">🚀 Railway Proxy Server | Host: ${hostname}</p>
        
        <div class="inline-flex items-center bg-white rounded-full px-6 py-3 shadow mb-6">
            <span class="text-2xl mr-3">${flagEmoji}</span>
            <div class="text-left">
                <p class="font-semibold">${proxies.length} Proxies Available</p>
                <p class="text-sm text-gray-500">Page ${currentPage + 1} of ${totalPages}</p>
            </div>
        </div>
        
        <!-- Quick Links -->
        <div class="flex flex-wrap justify-center gap-3 mb-8">
            <a href="/sub/0" class="bg-blue-500 hover:bg-blue-600 text-white px-4 py-2 rounded-lg">
                <i class="fas fa-home mr-2"></i>Home
            </a>
            <a href="/api/v1/sub?format=clash" class="bg-purple-500 hover:bg-purple-600 text-white px-4 py-2 rounded-lg">
                <i class="fas fa-download mr-2"></i>Clash Config
            </a>
            <a href="/api/v1/sub?format=raw" class="bg-green-500 hover:bg-green-600 text-white px-4 py-2 rounded-lg">
                <i class="fas fa-code mr-2"></i>Raw Links
            </a>
            <a href="/status" class="bg-yellow-500 hover:bg-yellow-600 text-white px-4 py-2 rounded-lg">
                <i class="fas fa-chart-line mr-2"></i>Status
            </a>
        </div>
    </header>
    
    <!-- Proxy Grid -->
    <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6 mb-12">
        ${proxies.map(proxy => `
        <div class="proxy-card bg-white rounded-xl shadow-lg border border-gray-200 p-6">
            <div class="flex items-start justify-between mb-4">
                <div class="flex items-center">
                    <span class="text-3xl mr-3">${getFlagEmoji(proxy.country)}</span>
                    <div>
                        <h3 class="font-bold text-lg text-gray-800">${proxy.country}</h3>
                        <p class="text-sm text-gray-500">${proxy.org}</p>
                    </div>
                </div>
                <span class="bg-blue-100 text-blue-800 text-xs font-semibold px-3 py-1 rounded-full">
                    #${proxy.id}
                </span>
            </div>
            
            <div class="space-y-3 mb-6">
                <div class="flex items-center">
                    <i class="fas fa-network-wired text-gray-400 mr-3 w-5"></i>
                    <span class="font-mono text-gray-700">${proxy.ip}</span>
                </div>
                <div class="flex items-center">
                    <i class="fas fa-plug text-gray-400 mr-3 w-5"></i>
                    <span class="font-mono text-gray-700">${proxy.port}</span>
                </div>
            </div>
            
            <div class="space-y-2">
                <button onclick="copyConfig('${generateVlessConfig(proxy, 'YOUR-UUID-HERE', hostname, 443, true)}')" 
                        class="w-full bg-gradient-to-r from-blue-500 to-purple-500 hover:from-blue-600 hover:to-purple-600 text-white py-2 rounded-lg copy-btn transition">
                    <i class="fas fa-copy mr-2"></i>Copy VLESS TLS
                </button>
                <button onclick="copyConfig('${generateTrojanConfig(proxy, 'YOUR-UUID-HERE', hostname, 80, false)}')" 
                        class="w-full bg-gradient-to-r from-green-500 to-teal-500 hover:from-green-600 hover:to-teal-600 text-white py-2 rounded-lg copy-btn transition">
                    <i class="fas fa-copy mr-2"></i>Copy Trojan NTLS
                </button>
            </div>
        </div>
        `).join('')}
    </div>
    
    <!-- Pagination -->
    ${totalPages > 1 ? `
    <div class="flex justify-center items-center space-x-4 mb-12">
        <a href="/sub/${Math.max(0, currentPage - 1)}" 
           class="px-5 py-2 bg-gray-200 hover:bg-gray-300 rounded-lg ${currentPage === 0 ? 'opacity-50 pointer-events-none' : ''}">
            <i class="fas fa-chevron-left mr-2"></i>Previous
        </a>
        
        <div class="flex space-x-2">
            ${Array.from({length: Math.min(5, totalPages)}, (_, i) => {
                const pageNum = i + Math.max(0, currentPage - 2);
                if (pageNum >= totalPages) return '';
                return `
                <a href="/sub/${pageNum}" 
                   class="w-10 h-10 flex items-center justify-center rounded-lg ${pageNum === currentPage ? 'bg-blue-500 text-white' : 'bg-gray-100 hover:bg-gray-200'}">
                    ${pageNum + 1}
                </a>`;
            }).join('')}
        </div>
        
        <a href="/sub/${Math.min(totalPages - 1, currentPage + 1)}" 
           class="px-5 py-2 bg-gray-200 hover:bg-gray-300 rounded-lg ${currentPage === totalPages - 1 ? 'opacity-50 pointer-events-none' : ''}">
            Next<i class="fas fa-chevron-right ml-2"></i>
        </a>
    </div>
    ` : ''}
    
    <!-- Footer -->
    <footer class="text-center text-gray-500 pt-8 border-t border-gray-200">
        <p class="mb-2">
            <i class="fas fa-heart text-red-500 mr-2"></i>
            Powered by <span class="font-semibold">Railway.app</span>
        </p>
        <p class="text-sm">
            Server: ${hostname} | Uptime: ${Math.floor(process.uptime() / 3600)}h 
            | Updated: ${new Date().toLocaleTimeString()}
        </p>
        <p class="text-xs mt-4 text-gray-400">
            This service provides proxy configurations. Use responsibly according to local laws.
        </p>
    </footer>
</div>

<!-- Notification Toast -->
<div id="toast" class="fixed bottom-5 right-5 bg-green-500 text-white px-6 py-3 rounded-lg shadow-xl transform translate-y-full transition-transform duration-300">
    <i class="fas fa-check-circle mr-2"></i>
    <span id="toast-message">Config copied to clipboard!</span>
</div>

<script>
    async function copyConfig(configText) {
        try {
            // Replace placeholder UUID with a real one
            const uuid = crypto.randomUUID ? crypto.randomUUID() : 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function(c) {
                const r = Math.random() * 16 | 0, v = c === 'x' ? r : (r & 0x3 | 0x8);
                return v.toString(16);
            });
            
            const finalConfig = configText.replace('YOUR-UUID-HERE', uuid);
            await navigator.clipboard.writeText(finalConfig);
            
            // Show toast
            const toast = document.getElementById('toast');
            const message = document.getElementById('toast-message');
            message.textContent = 'Configuration copied to clipboard!';
            toast.classList.remove('translate-y-full');
            
            setTimeout(() => {
                toast.classList.add('translate-y-full');
            }, 3000);
        } catch (err) {
            alert('Failed to copy: ' + err.message);
        }
    }
    
    // Auto-refresh page every 5 minutes
    setTimeout(() => {
        location.reload();
    }, 5 * 60 * 1000);
</script>
</body>
</html>`;

  return html;
}

async function tcpHealthCheck(host, port, timeout = 3000) {
  return new Promise((resolve) => {
    const startTime = Date.now();
    const socket = require('net').createConnection(port, host, () => {
      const delay = Date.now() - startTime;
      socket.destroy();
      resolve({ alive: true, delay });
    });
    
    socket.setTimeout(timeout);
    
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ alive: false, delay: timeout });
    });
    
    socket.on('error', () => {
      resolve({ alive: false, delay: null });
    });
  });
}

// ======================
// WEBSOCKET HANDLER
// ======================

wss.on('connection', (ws, req) => {
  const clientId = Math.random().toString(36).substring(7);
  console.log(`🔗 WebSocket connected: ${clientId} (${req.socket.remoteAddress})`);
  
  ws.on('message', (message) => {
    console.log(`📨 WS ${clientId}: ${message.length} bytes`);
    // Echo back for testing
    ws.send(JSON.stringify({
      type: 'echo',
      message: `Received ${message.length} bytes`,
      timestamp: new Date().toISOString()
    }));
  });
  
  ws.on('close', () => {
    console.log(`🔌 WebSocket disconnected: ${clientId}`);
  });
  
  // Send welcome message
  ws.send(JSON.stringify({
    type: 'welcome',
    message: `Connected to Railway Proxy Server`,
    clientId: clientId,
    domain: CONFIG.DOMAIN,
    timestamp: new Date().toISOString()
  }));
});

// ======================
// START SERVER
// ======================

// Initial fetch
getProxyList().then(() => {
  console.log('✅ Initial proxy list loaded');
});

server.listen(CONFIG.PORT, '0.0.0.0', () => {
  console.log('\n========================================');
  console.log(`   🚀 Railway Proxy Server Started!`);
  console.log('========================================');
  console.log(`   Local: http://localhost:${CONFIG.PORT}`);
  console.log(`   Public: https://${CONFIG.DOMAIN}`);
  console.log(`   WebSocket: ws://${CONFIG.DOMAIN}/ws`);
  console.log('========================================');
  console.log('\nAvailable Endpoints:');
  console.log(`  • GET  /           - Redirect to /sub/0`);
  console.log(`  • GET  /sub/:page  - Subscription page`);
  console.log(`  • GET  /api/v1/sub - API subscription`);
  console.log(`  • GET  /check      - Proxy health check`);
  console.log(`  • GET  /status     - Server status`);
  console.log(`  • POST /api/v1/refresh - Refresh proxy list`);
  console.log('========================================\n');
});

// Graceful shutdown
process.on('SIGTERM', () => {
  console.log('🛑 SIGTERM received. Shutting down gracefully...');
  wss.close(() => {
    server.close(() => {
      console.log('✅ Server closed');
      process.exit(0);
    });
  });
});