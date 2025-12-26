import express from 'express';
import { WebSocketServer } from 'ws';
import { createServer } from 'http';
import { connect } from 'net';
import fetch from 'node-fetch';
import crypto from 'crypto';

const app = express();
const server = createServer(app);

// Variabel dari environment Railway
const ROOT_DOMAIN = process.env.ROOT_DOMAIN || 'example.com';
const SERVICE_NAME = process.env.SERVICE_NAME || 'vip';
const PROXY_BANK_URL = process.env.PROXY_BANK_URL || 'https://raw.githubusercontent.com/FoolVPN-ID/Nautica/main/proxyList.txt';
const PROXY_HEALTH_CHECK_API = process.env.PROXY_HEALTH_CHECK_API || 'https://id1.foolvpn.me/api/v1/check';
const CONVERTER_URL = process.env.CONVERTER_URL || 'https://api.foolvpn.me/convert';
const PORT = process.env.PORT || 3000;

const APP_DOMAIN = `${SERVICE_NAME}.${ROOT_DOMAIN}`;
const PORTS = [443, 80];
const PROTOCOLS = ['trojan', 'vless', 'ss'];
const PROXY_PER_PAGE = 24;
const WS_READY_STATE_OPEN = 1;
const WS_READY_STATE_CLOSING = 2;
const CORS_HEADER_OPTIONS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,HEAD,POST,OPTIONS",
  "Access-Control-Max-Age": "86400",
};

let cachedProxyList = [];
let proxyIP = "";

// Middleware
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Helper Functions
function reverse(s) {
  return s.split("").reverse().join("");
}

function getFlagEmoji(isoCode) {
  const codePoints = isoCode
    .toUpperCase()
    .split("")
    .map((char) => 127397 + char.charCodeAt(0));
  return String.fromCodePoint(...codePoints);
}

function shuffleArray(array) {
  let currentIndex = array.length;
  while (currentIndex != 0) {
    let randomIndex = Math.floor(Math.random() * currentIndex);
    currentIndex--;
    [array[currentIndex], array[randomIndex]] = [array[randomIndex], array[currentIndex]];
  }
}

async function getProxyList(proxyBankUrl = PROXY_BANK_URL) {
  try {
    const proxyBank = await fetch(proxyBankUrl);
    if (proxyBank.status == 200) {
      const text = (await proxyBank.text()) || "";
      const proxyString = text.split("\n").filter(Boolean);
      cachedProxyList = proxyString
        .map((entry) => {
          const [proxyIP, proxyPort, country, org] = entry.split(",");
          return {
            proxyIP: proxyIP || "Unknown",
            proxyPort: proxyPort || "Unknown",
            country: country || "Unknown",
            org: org || "Unknown Org",
          };
        })
        .filter(Boolean);
    }
    return cachedProxyList;
  } catch (error) {
    console.error("Error fetching proxy list:", error);
    return [];
  }
}

// Websocket Handler
const wss = new WebSocketServer({ server, path: '/ws' });

wss.on('connection', (ws, req) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const pathname = url.pathname;
  
  let remoteSocket = null;
  let isDNS = false;
  
  ws.on('message', async (message) => {
    if (isDNS) {
      // Handle DNS UDP
      return;
    }
    
    if (remoteSocket) {
      remoteSocket.write(message);
      return;
    }
    
    // Parse protocol
    const protocol = await protocolSniffer(message);
    let protocolHeader;
    
    if (protocol === 'trojan') {
      protocolHeader = parseNajortHeader(message);
    } else if (protocol === 'vless') {
      protocolHeader = parseVlessHeader(message);
    } else if (protocol === 'ss') {
      protocolHeader = parseSsHeader(message);
    } else {
      ws.close(1002, 'Unknown protocol');
      return;
    }
    
    if (protocolHeader.hasError) {
      ws.close(1002, protocolHeader.message);
      return;
    }
    
    if (protocolHeader.isUDP) {
      if (protocolHeader.portRemote === 53) {
        isDNS = true;
        // Handle DNS
        return;
      } else {
        ws.close(1002, 'UDP only support for DNS port 53');
        return;
      }
    }
    
    // TCP Connection
    remoteSocket = connect({
      host: protocolHeader.addressRemote,
      port: protocolHeader.portRemote
    });
    
    remoteSocket.on('data', (data) => {
      if (ws.readyState === WS_READY_STATE_OPEN) {
        ws.send(data);
      }
    });
    
    remoteSocket.on('error', (err) => {
      console.error('Remote socket error:', err);
      ws.close(1006);
    });
    
    remoteSocket.on('close', () => {
      ws.close();
    });
    
    // Send initial data
    remoteSocket.write(protocolHeader.rawClientData);
    
    ws.on('close', () => {
      if (remoteSocket) remoteSocket.end();
    });
  });
  
  ws.on('error', (err) => {
    console.error('WebSocket error:', err);
  });
});

// Protocol Parsers (disesuaikan untuk Node.js Buffer)
function parseSsHeader(buffer) {
  const addressType = buffer[0];
  let addressLength = 0;
  let addressValue = "";
  let offset = 1;
  
  switch (addressType) {
    case 1: // IPv4
      addressLength = 4;
      addressValue = Array.from(buffer.slice(offset, offset + addressLength)).join('.');
      break;
    case 3: // Domain
      addressLength = buffer[offset];
      offset += 1;
      addressValue = buffer.slice(offset, offset + addressLength).toString();
      break;
    case 4: // IPv6
      addressLength = 16;
      const ipv6 = [];
      for (let i = 0; i < 8; i++) {
        ipv6.push(buffer.readUInt16BE(offset + i * 2).toString(16));
      }
      addressValue = ipv6.join(':');
      break;
    default:
      return { hasError: true, message: `Invalid address type: ${addressType}` };
  }
  
  offset += addressLength;
  const portRemote = buffer.readUInt16BE(offset);
  
  return {
    hasError: false,
    addressRemote: addressValue,
    portRemote: portRemote,
    rawClientData: buffer.slice(offset + 2),
    isUDP: portRemote === 53
  };
}

function parseVlessHeader(buffer) {
  // Simplified Vless parser
  if (buffer.length < 16) {
    return { hasError: true, message: 'Invalid VLESS header' };
  }
  
  const version = buffer[0];
  const optionsLength = buffer[17];
  let offset = 18 + optionsLength;
  
  const command = buffer[offset];
  const isUDP = command === 2;
  offset += 1;
  
  const portRemote = buffer.readUInt16BE(offset);
  offset += 2;
  
  const addressType = buffer[offset];
  offset += 1;
  let addressValue = "";
  
  switch (addressType) {
    case 1: // IPv4
      addressValue = Array.from(buffer.slice(offset, offset + 4)).join('.');
      offset += 4;
      break;
    case 2: // Domain
      const domainLength = buffer[offset];
      offset += 1;
      addressValue = buffer.slice(offset, offset + domainLength).toString();
      offset += domainLength;
      break;
    case 3: // IPv6
      const ipv6 = [];
      for (let i = 0; i < 8; i++) {
        ipv6.push(buffer.readUInt16BE(offset + i * 2).toString(16));
      }
      addressValue = ipv6.join(':');
      offset += 16;
      break;
    default:
      return { hasError: true, message: 'Invalid address type' };
  }
  
  return {
    hasError: false,
    addressRemote: addressValue,
    portRemote: portRemote,
    rawClientData: buffer.slice(offset),
    isUDP: isUDP
  };
}

function parseNajortHeader(buffer) {
  // Simplified Trojan parser
  if (buffer.length < 56) {
    return { hasError: true, message: 'Invalid Trojan header' };
  }
  
  const socks5Data = buffer.slice(56);
  if (socks5Data.length < 6) {
    return { hasError: true, message: 'Invalid SOCKS5 data' };
  }
  
  const command = socks5Data[0];
  const isUDP = command === 3;
  let offset = 1;
  
  const addressType = socks5Data[offset];
  offset += 1;
  let addressValue = "";
  
  switch (addressType) {
    case 1: // IPv4
      addressValue = Array.from(socks5Data.slice(offset, offset + 4)).join('.');
      offset += 4;
      break;
    case 3: // Domain
      const domainLength = socks5Data[offset];
      offset += 1;
      addressValue = socks5Data.slice(offset, offset + domainLength).toString();
      offset += domainLength;
      break;
    case 4: // IPv6
      const ipv6 = [];
      for (let i = 0; i < 8; i++) {
        ipv6.push(socks5Data.readUInt16BE(offset + i * 2).toString(16));
      }
      addressValue = ipv6.join(':');
      offset += 16;
      break;
    default:
      return { hasError: true, message: 'Invalid address type' };
  }
  
  const portRemote = socks5Data.readUInt16BE(offset);
  offset += 2;
  
  return {
    hasError: false,
    addressRemote: addressValue,
    portRemote: portRemote,
    rawClientData: socks5Data.slice(offset),
    isUDP: isUDP
  };
}

async function protocolSniffer(buffer) {
  if (buffer.length >= 62) {
    const delimiter = buffer.slice(56, 60);
    if (delimiter[0] === 0x0d && delimiter[1] === 0x0a) {
      if (delimiter[2] === 0x01 || delimiter[2] === 0x03 || delimiter[2] === 0x7f) {
        if (delimiter[3] === 0x01 || delimiter[3] === 0x03 || delimiter[3] === 0x04) {
          return 'trojan';
        }
      }
    }
  }
  
  if (buffer.length >= 17) {
    const uuid = buffer.slice(1, 17).toString('hex');
    if (uuid.match(/^[0-9a-f]{8}[0-9a-f]{4}4[0-9a-f]{3}[89ab][0-9a-f]{3}[0-9a-f]{12}$/i)) {
      return 'vless';
    }
  }
  
  return 'ss';
}

// API Routes
app.get('/sub', async (req, res) => {
  try {
    const page = parseInt(req.query.page) || 0;
    const countryFilter = req.query.cc ? req.query.cc.split(',') : [];
    const proxyBankUrl = req.query['proxy-list'] || PROXY_BANK_URL;
    
    let proxyList = await getProxyList(proxyBankUrl);
    
    if (countryFilter.length > 0) {
      proxyList = proxyList.filter(proxy => countryFilter.includes(proxy.country));
    }
    
    const hostname = req.headers.host || APP_DOMAIN;
    const html = generateConfigPage(req, hostname, proxyList, page);
    
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(html);
  } catch (error) {
    console.error('Error in /sub:', error);
    res.status(500).send('Internal Server Error');
  }
});

app.get('/api/v1/sub', async (req, res) => {
  try {
    const countryFilter = req.query.cc ? req.query.cc.split(',') : [];
    const portFilter = req.query.port ? req.query.port.split(',').map(p => parseInt(p)) : PORTS;
    const protocolFilter = req.query.vpn ? req.query.vpn.split(',') : PROTOCOLS;
    const limit = parseInt(req.query.limit) || 10;
    const format = req.query.format || 'raw';
    const domain = req.query.domain || APP_DOMAIN;
    
    let proxyList = await getProxyList();
    
    if (countryFilter.length > 0) {
      proxyList = proxyList.filter(proxy => countryFilter.includes(proxy.country));
    }
    
    shuffleArray(proxyList);
    
    const uuid = crypto.randomUUID();
    const result = [];
    
    for (const proxy of proxyList) {
      if (result.length >= limit) break;
      
      for (const port of portFilter) {
        for (const protocol of protocolFilter) {
          if (result.length >= limit) break;
          
          let uri = '';
          if (protocol === 'vless') {
            uri = `vless://${uuid}@${domain}:${port}?encryption=none&security=${port === 443 ? 'tls' : 'none'}&type=ws&host=${domain}&path=/${proxy.proxyIP}-${proxy.proxyPort}#${getFlagEmoji(proxy.country)} ${proxy.org}`;
          } else if (protocol === 'trojan') {
            uri = `trojan://${uuid}@${domain}:${port}?security=${port === 443 ? 'tls' : 'none'}&type=ws&host=${domain}&path=/${proxy.proxyIP}-${proxy.proxyPort}#${getFlagEmoji(proxy.country)} ${proxy.org}`;
          } else if (protocol === 'ss') {
            const password = Buffer.from(`none:${uuid}`).toString('base64');
            uri = `ss://${password}@${domain}:${port}?plugin=v2ray-plugin${port === 80 ? '' : ';tls'};host=${domain};path=/${proxy.proxyIP}-${proxy.proxyPort}#${getFlagEmoji(proxy.country)} ${proxy.org}`;
          }
          
          if (uri) result.push(uri);
        }
      }
    }
    
    if (format === 'raw') {
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.send(result.join('\n'));
    } else {
      // Convert to other formats
      try {
        const convertRes = await fetch(CONVERTER_URL, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            url: result.join(','),
            format: format,
            template: 'cf'
          })
        });
        
        if (convertRes.ok) {
          const text = await convertRes.text();
          res.setHeader('Content-Type', 'text/plain; charset=utf-8');
          res.send(text);
        } else {
          res.status(500).send('Conversion failed');
        }
      } catch (error) {
        res.status(500).send('Conversion error');
      }
    }
  } catch (error) {
    console.error('Error in /api/v1/sub:', error);
    res.status(500).send('Internal Server Error');
  }
});

app.get('/api/v1/myip', (req, res) => {
  const ip = req.headers['x-forwarded-for'] || req.headers['x-real-ip'] || req.connection.remoteAddress;
  res.json({
    ip: ip,
    country: req.headers['cf-ipcountry'] || 'Unknown',
    asOrganization: 'Unknown'
  });
});

app.get('/check', async (req, res) => {
  try {
    const target = req.query.target;
    if (!target) {
      return res.status(400).json({ error: 'Target parameter required' });
    }
    
    const [ip, port = '443'] = target.split(':');
    const checkRes = await fetch(`${PROXY_HEALTH_CHECK_API}?ip=${ip}:${port}`);
    
    if (checkRes.ok) {
      const data = await checkRes.json();
      res.json(data);
    } else {
      res.status(500).json({ error: 'Health check failed' });
    }
  } catch (error) {
    console.error('Error in /check:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Generate HTML Page
function generateConfigPage(req, hostname, proxyList, page = 0) {
  const startIndex = PROXY_PER_PAGE * page;
  const totalPages = Math.ceil(proxyList.length / PROXY_PER_PAGE);
  
  let html = `
  <!DOCTYPE html>
  <html>
  <head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Proxy List - ${SERVICE_NAME}</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <style>
      .proxy-card { transition: all 0.3s; }
      .proxy-card:hover { transform: translateY(-5px); }
    </style>
  </head>
  <body class="bg-gray-100">
    <div class="container mx-auto px-4 py-8">
      <h1 class="text-3xl font-bold text-center mb-8">${SERVICE_NAME.toUpperCase()} Proxy List</h1>
      
      <div class="bg-white rounded-lg shadow-lg p-6 mb-6">
        <div class="flex justify-between items-center mb-4">
          <div>
            <span class="font-semibold">Total Proxies:</span> ${proxyList.length}
          </div>
          <div>
            <span class="font-semibold">Page:</span> ${page + 1}/${totalPages}
          </div>
        </div>
        
        <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
  `;
  
  for (let i = startIndex; i < startIndex + PROXY_PER_PAGE; i++) {
    const proxy = proxyList[i];
    if (!proxy) break;
    
    const { proxyIP, proxyPort, country, org } = proxy;
    
    html += `
      <div class="proxy-card bg-gray-50 rounded-lg p-4 border border-gray-200">
        <div class="flex items-center mb-3">
          <img src="https://hatscripts.github.io/circle-flags/flags/${country.toLowerCase()}.svg" 
               width="24" height="24" class="mr-2">
          <span class="font-semibold">${country}</span>
        </div>
        
        <div class="mb-2">
          <span class="text-gray-600">IP:</span> ${proxyIP}
        </div>
        <div class="mb-2">
          <span class="text-gray-600">Port:</span> ${proxyPort}
        </div>
        <div class="mb-4">
          <span class="text-gray-600">ISP:</span> ${org}
        </div>
        
        <div class="space-y-2">
          <button onclick="copyConfig('vless', '${proxyIP}', '${proxyPort}', '${country}')" 
                  class="w-full bg-blue-500 text-white py-2 rounded hover:bg-blue-600">
            Copy VLESS
          </button>
          <button onclick="copyConfig('trojan', '${proxyIP}', '${proxyPort}', '${country}')" 
                  class="w-full bg-green-500 text-white py-2 rounded hover:bg-green-600">
            Copy Trojan
          </button>
          <button onclick="copyConfig('ss', '${proxyIP}', '${proxyPort}', '${country}')" 
                  class="w-full bg-purple-500 text-white py-2 rounded hover:bg-purple-600">
            Copy Shadowsocks
          </button>
        </div>
      </div>
    `;
  }
  
  html += `
        </div>
        
        <div class="flex justify-center mt-8 space-x-4">
          ${page > 0 ? `<a href="/sub?page=${page - 1}" class="px-4 py-2 bg-gray-200 rounded hover:bg-gray-300">Previous</a>` : ''}
          ${page < totalPages - 1 ? `<a href="/sub?page=${page + 1}" class="px-4 py-2 bg-blue-500 text-white rounded hover:bg-blue-600">Next</a>` : ''}
        </div>
      </div>
    </div>
    
    <script>
      function copyConfig(type, ip, port, country) {
        const uuid = crypto.randomUUID();
        let config = '';
        
        if (type === 'vless') {
          config = \`vless://\${uuid}@${hostname}:443?encryption=none&security=tls&type=ws&host=${hostname}&path=/\${ip}-\${port}#\${country}\`;
        } else if (type === 'trojan') {
          config = \`trojan://\${uuid}@${hostname}:443?security=tls&type=ws&host=${hostname}&path=/\${ip}-\${port}#\${country}\`;
        } else if (type === 'ss') {
          const password = btoa(\`none:\${uuid}\`);
          config = \`ss://\${password}@${hostname}:443?plugin=v2ray-plugin;tls;host=${hostname};path=/\${ip}-\${port}#\${country}\`;
        }
        
        navigator.clipboard.writeText(config).then(() => {
          alert('Config copied to clipboard!');
        });
      }
    </script>
  </body>
  </html>
  `;
  
  return html;
}

// Default route
app.get('/', (req, res) => {
  res.redirect('/sub');
});

// Start server
server.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
  console.log(`WebSocket available at ws://localhost:${PORT}/ws`);
});