import type {
  ClientBuiltinProfile,
  ClientKind,
  DataSensitivity,
  DestinationControl,
  ParsedMcpServer,
  ServerCapabilityEntry,
  SideEffect,
  SourceTrust,
  ToolCapability,
} from '../types.js';

export const REGISTRY_VERIFIED_AT = '2026-12-20';

/**
 * Curated per-tool capability registry for 22 mainstream MCP servers.
 * Each entry tracks per-tool trust, sensitivity, side effects, and destination control
 * instead of crude server-wide tags (addresses P1-1 / P2 review findings).
 */
export const CURATED_SERVER_REGISTRY: ServerCapabilityEntry[] = [
  {
    id: 'filesystem',
    displayName: 'Filesystem MCP',
    aliases: ['filesystem', '@modelcontextprotocol/server-filesystem', 'server-filesystem'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [9, 14],
    estimatedTokensRange: [1600, 2800],
    summary: {
      en: 'Reads and writes local workspace files; can access sensitive local configs (.env, keys) if scope is too broad.',
      'zh-Hant': '讀寫本機檔案；若授權目錄過寬，可能讀到 .env、金鑰等敏感檔案。',
    },
    tools: [
      { toolPattern: 'read_*', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'list_*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'search_*', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'get_file_info', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'write_*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'local_write', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'edit_*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'local_write', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'move_*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'local_write', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'create_directory', sourceTrust: 'trusted', dataSensitivity: 'public', sideEffect: 'local_write', destinationControl: 'none', confidence: 'verified' },
    ],
  },
  {
    id: 'github',
    displayName: 'GitHub MCP',
    aliases: ['github', '@modelcontextprotocol/server-github', 'github-mcp-server', 'api.githubcopilot.com/mcp'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [25, 55],
    estimatedTokensRange: [5500, 14000],
    defaultDestinations: ['github.com', 'api.github.com'],
    summary: {
      en: 'Reads public/untrusted issues and PRs, accesses private repos, and can publish comments, pushes, or pull requests.',
      'zh-Hant': '可讀公開 Issue/PR（外部不可信內容）、存取私有倉庫，並可公開發文或送出 PR。',
    },
    tools: [
      { toolPattern: '*issue*', sourceTrust: 'untrusted', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['github.com'], confidence: 'verified' },
      { toolPattern: 'get_*', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['github.com'], confidence: 'verified' },
      { toolPattern: 'list_*', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['github.com'], confidence: 'verified' },
      { toolPattern: 'search_*', sourceTrust: 'untrusted', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['github.com'], confidence: 'verified' },
      { toolPattern: 'create_issue*', sourceTrust: 'trusted', dataSensitivity: 'public', sideEffect: 'external_egress', destinationControl: 'user_scoped', defaultDestinations: ['github.com'], confidence: 'verified' },
      { toolPattern: 'create_pull_request*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'external_egress', destinationControl: 'user_scoped', defaultDestinations: ['github.com'], confidence: 'verified' },
      { toolPattern: 'add_issue_comment', sourceTrust: 'trusted', dataSensitivity: 'public', sideEffect: 'external_egress', destinationControl: 'user_scoped', defaultDestinations: ['github.com'], confidence: 'verified' },
      { toolPattern: 'push_files', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'external_egress', destinationControl: 'user_scoped', defaultDestinations: ['github.com'], confidence: 'verified' },
      { toolPattern: 'create_or_update_file', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'external_egress', destinationControl: 'user_scoped', defaultDestinations: ['github.com'], confidence: 'verified' },
    ],
  },
  {
    id: 'git',
    displayName: 'Git MCP',
    aliases: ['git', '@modelcontextprotocol/server-git', 'mcp-server-git'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [10, 14],
    estimatedTokensRange: [1500, 2600],
    summary: {
      en: 'Inspects local repository history and diffs (untrusted commit messages) and creates local commits/branches.',
      'zh-Hant': '讀取本地 Git 歷史與差異（可能含陌生提交訊息），並可建立本地分支與提交。',
    },
    tools: [
      { toolPattern: 'git_status', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'git_diff*', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'git_log', sourceTrust: 'untrusted', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'git_show', sourceTrust: 'untrusted', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'git_commit', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'local_write', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'git_add', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'local_write', destinationControl: 'none', confidence: 'verified' },
    ],
  },
  {
    id: 'fetch',
    displayName: 'Web Fetch MCP',
    aliases: ['fetch', '@modelcontextprotocol/server-fetch', 'mcp-server-fetch'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [1, 3],
    estimatedTokensRange: [300, 800],
    summary: {
      en: 'Fetches arbitrary external URLs; primary untrusted content entry and potential URL-query exfiltration channel.',
      'zh-Hant': '抓取任意外部網址；既是主要不可信內容入口，也可能透過 URL 查詢參數外洩資料。',
    },
    tools: [
      { toolPattern: 'fetch*', sourceTrust: 'untrusted', dataSensitivity: 'public', sideEffect: 'external_egress', destinationControl: 'attacker_controllable', confidence: 'verified' },
    ],
  },
  {
    id: 'playwright',
    displayName: 'Playwright MCP',
    aliases: ['playwright', '@playwright/mcp', '@executeautomation/playwright-mcp-server'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [20, 35],
    estimatedTokensRange: [4500, 9000],
    summary: {
      en: 'Controls a live browser: ingests untrusted web pages, submits forms/network requests to arbitrary URLs, and can evaluate JS.',
      'zh-Hant': '控制實體瀏覽器：讀入外部不可信網頁、可填表送出至任意網站並執行頁面腳本。',
    },
    tools: [
      { toolPattern: 'browser_navigate', sourceTrust: 'untrusted', dataSensitivity: 'public', sideEffect: 'external_egress', destinationControl: 'attacker_controllable', confidence: 'verified' },
      { toolPattern: 'browser_snapshot', sourceTrust: 'untrusted', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'browser_type', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'external_egress', destinationControl: 'attacker_controllable', confidence: 'verified' },
      { toolPattern: 'browser_click', sourceTrust: 'untrusted', dataSensitivity: 'public', sideEffect: 'external_egress', destinationControl: 'attacker_controllable', confidence: 'verified' },
      { toolPattern: 'browser_evaluate', sourceTrust: 'untrusted', dataSensitivity: 'private', sideEffect: 'code_exec', destinationControl: 'attacker_controllable', confidence: 'verified' },
    ],
  },
  {
    id: 'chrome-devtools',
    displayName: 'Chrome DevTools MCP',
    aliases: ['chrome-devtools', 'chrome-devtools-mcp'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [25, 40],
    estimatedTokensRange: [5000, 11000],
    summary: {
      en: 'Attaches to an authenticated Chrome profile; inherits logged-in browser sessions alongside untrusted web pages.',
      'zh-Hant': '連線至已登入的 Chrome 瀏覽器；同時接觸不可信網頁與已登入網站權限。',
    },
    tools: [
      { toolPattern: 'navigate_page', sourceTrust: 'untrusted', dataSensitivity: 'private', sideEffect: 'external_egress', destinationControl: 'attacker_controllable', confidence: 'verified' },
      { toolPattern: 'take_snapshot', sourceTrust: 'untrusted', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'fill*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'external_egress', destinationControl: 'attacker_controllable', confidence: 'verified' },
      { toolPattern: 'evaluate_script', sourceTrust: 'untrusted', dataSensitivity: 'secret', sideEffect: 'code_exec', destinationControl: 'attacker_controllable', confidence: 'verified' },
      { toolPattern: 'list_network_requests', sourceTrust: 'untrusted', dataSensitivity: 'secret', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
    ],
  },
  {
    id: 'puppeteer',
    displayName: 'Puppeteer MCP',
    aliases: ['puppeteer', '@modelcontextprotocol/server-puppeteer'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [7, 10],
    estimatedTokensRange: [1200, 2200],
    summary: {
      en: 'Automates headless Chromium; reads arbitrary web pages and evaluates JavaScript.',
      'zh-Hant': '自動化無頭瀏覽器；讀取任意外部網頁並可執行腳本。',
    },
    tools: [
      { toolPattern: 'puppeteer_navigate', sourceTrust: 'untrusted', dataSensitivity: 'public', sideEffect: 'external_egress', destinationControl: 'attacker_controllable', confidence: 'verified' },
      { toolPattern: 'puppeteer_fill', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'external_egress', destinationControl: 'attacker_controllable', confidence: 'verified' },
      { toolPattern: 'puppeteer_evaluate', sourceTrust: 'untrusted', dataSensitivity: 'private', sideEffect: 'code_exec', destinationControl: 'attacker_controllable', confidence: 'verified' },
    ],
  },
  {
    id: 'firecrawl',
    displayName: 'Firecrawl MCP',
    aliases: ['firecrawl', 'firecrawl-mcp'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [8, 18],
    estimatedTokensRange: [2500, 6500],
    defaultDestinations: ['api.firecrawl.dev'],
    summary: {
      en: 'Scrapes and searches external web content; primary untrusted content source.',
      'zh-Hant': '爬取與搜尋外部網頁；屬於不可信外部內容來源。',
    },
    tools: [
      { toolPattern: 'firecrawl_scrape', sourceTrust: 'untrusted', dataSensitivity: 'public', sideEffect: 'external_egress', destinationControl: 'attacker_controllable', confidence: 'verified' },
      { toolPattern: 'firecrawl_crawl', sourceTrust: 'untrusted', dataSensitivity: 'public', sideEffect: 'external_egress', destinationControl: 'attacker_controllable', confidence: 'verified' },
      { toolPattern: 'firecrawl_search', sourceTrust: 'untrusted', dataSensitivity: 'public', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['api.firecrawl.dev'], confidence: 'verified' },
    ],
  },
  {
    id: 'brave-search',
    displayName: 'Brave Search MCP',
    aliases: ['brave-search', '@modelcontextprotocol/server-brave-search'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [2, 4],
    estimatedTokensRange: [500, 1100],
    defaultDestinations: ['api.search.brave.com'],
    summary: {
      en: 'Returns untrusted web search snippets via Brave API.',
      'zh-Hant': '回傳外部網頁搜尋摘要（屬不可信來源）。',
    },
    tools: [
      { toolPattern: 'brave_*', sourceTrust: 'untrusted', dataSensitivity: 'public', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['api.search.brave.com'], confidence: 'verified' },
    ],
  },
  {
    id: 'tavily',
    displayName: 'Tavily Search MCP',
    aliases: ['tavily', 'mcp.tavily.com', 'tavily-mcp'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [2, 5],
    estimatedTokensRange: [700, 1800],
    defaultDestinations: ['api.tavily.com', 'mcp.tavily.com'],
    summary: {
      en: 'Searches and extracts external web pages via Tavily; untrusted content ingestion source.',
      'zh-Hant': '透過 Tavily 搜尋與擷取外部網頁內容（屬不可信外部內容來源）。',
    },
    tools: [
      { toolPattern: '*search*', sourceTrust: 'untrusted', dataSensitivity: 'public', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['api.tavily.com'], confidence: 'verified' },
      { toolPattern: '*extract*', sourceTrust: 'untrusted', dataSensitivity: 'public', sideEffect: 'external_egress', destinationControl: 'attacker_controllable', confidence: 'verified' },
    ],
  },
  {
    id: 'gmail',
    displayName: 'Gmail / Email MCP',
    aliases: ['gmail', 'email', '@gongrzhe/server-gmail-autoauth-mcp', 'mcp-gmail', 'postmark'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [10, 20],
    estimatedTokensRange: [2200, 5000],
    defaultDestinations: ['gmail.googleapis.com'],
    summary: {
      en: 'High-impact combo: reads untrusted external emails AND private inbox data, and sends emails to arbitrary recipients.',
      'zh-Hant': '高風險組合：同時讀入外部陌生來信與私人信箱資料，且可寄信至任意外部收件人。',
    },
    tools: [
      { toolPattern: '*read*', sourceTrust: 'untrusted', dataSensitivity: 'secret', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: '*search*', sourceTrust: 'untrusted', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: '*list*', sourceTrust: 'untrusted', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: '*send*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'external_egress', destinationControl: 'attacker_controllable', confidence: 'verified' },
      { toolPattern: '*draft*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'local_write', destinationControl: 'user_scoped', confidence: 'verified' },
    ],
  },
  {
    id: 'slack',
    displayName: 'Slack MCP',
    aliases: ['slack', '@modelcontextprotocol/server-slack'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [8, 15],
    estimatedTokensRange: [1800, 3600],
    defaultDestinations: ['slack.com'],
    summary: {
      en: 'Reads internal/external workspace channels and posts messages to Slack channels or DMs.',
      'zh-Hant': '讀取團隊頻道訊息（含外部訪客頻道）並可於頻道或私訊發言。',
    },
    tools: [
      { toolPattern: '*history*', sourceTrust: 'untrusted', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['slack.com'], confidence: 'verified' },
      { toolPattern: '*list*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['slack.com'], confidence: 'verified' },
      { toolPattern: '*post*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'external_egress', destinationControl: 'user_scoped', defaultDestinations: ['slack.com'], confidence: 'verified' },
      { toolPattern: '*reply*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'external_egress', destinationControl: 'user_scoped', defaultDestinations: ['slack.com'], confidence: 'verified' },
    ],
  },
  {
    id: 'gdrive',
    displayName: 'Google Drive MCP',
    aliases: ['gdrive', 'google-drive', '@modelcontextprotocol/server-gdrive'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [4, 12],
    estimatedTokensRange: [900, 2600],
    defaultDestinations: ['googleapis.com'],
    summary: {
      en: 'Searches and reads private Drive documents (including externally shared docs).',
      'zh-Hant': '搜尋並讀取私人雲端硬碟文件（含外部共用文件）。',
    },
    tools: [
      { toolPattern: '*search*', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['googleapis.com'], confidence: 'verified' },
      { toolPattern: '*read*', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['googleapis.com'], confidence: 'verified' },
      { toolPattern: '*share*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'external_egress', destinationControl: 'attacker_controllable', confidence: 'verified' },
    ],
  },
  {
    id: 'postgres',
    displayName: 'PostgreSQL MCP',
    aliases: ['postgres', 'postgresql', '@modelcontextprotocol/server-postgres'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [1, 6],
    estimatedTokensRange: [400, 1500],
    summary: {
      en: 'Queries PostgreSQL databases containing private/production records.',
      'zh-Hant': '查詢 PostgreSQL 資料庫，常含用戶隱私或正式營運紀錄。',
    },
    tools: [
      { toolPattern: 'query', sourceTrust: 'mixed', dataSensitivity: 'secret', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'execute*', sourceTrust: 'trusted', dataSensitivity: 'secret', sideEffect: 'local_write', destinationControl: 'none', confidence: 'verified' },
    ],
  },
  {
    id: 'sqlite',
    displayName: 'SQLite MCP',
    aliases: ['sqlite', '@modelcontextprotocol/server-sqlite', 'mcp-server-sqlite'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [5, 8],
    estimatedTokensRange: [1000, 1900],
    summary: {
      en: 'Reads and writes local SQLite databases.',
      'zh-Hant': '讀寫本機 SQLite 資料庫。',
    },
    tools: [
      { toolPattern: 'read_query', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'list_tables', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'write_query', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'local_write', destinationControl: 'none', confidence: 'verified' },
    ],
  },
  {
    id: 'notion',
    displayName: 'Notion MCP',
    aliases: ['notion', '@notionhq/notion-mcp-server', 'mcp.notion.com'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [15, 25],
    estimatedTokensRange: [3500, 7500],
    defaultDestinations: ['notion.so', 'api.notion.com'],
    summary: {
      en: 'Reads and edits Notion workspace pages; shared/guest pages can introduce untrusted instructions.',
      'zh-Hant': '讀寫 Notion 知識庫；外部共用頁面可能引入不可信指示。',
    },
    tools: [
      { toolPattern: '*search*', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['api.notion.com'], confidence: 'verified' },
      { toolPattern: '*get*', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['api.notion.com'], confidence: 'verified' },
      { toolPattern: '*create*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'external_egress', destinationControl: 'user_scoped', defaultDestinations: ['api.notion.com'], confidence: 'verified' },
      { toolPattern: '*update*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'external_egress', destinationControl: 'user_scoped', defaultDestinations: ['api.notion.com'], confidence: 'verified' },
    ],
  },
  {
    id: 'linear',
    displayName: 'Linear MCP',
    aliases: ['linear', 'mcp.linear.app'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [12, 24],
    estimatedTokensRange: [2800, 6200],
    defaultDestinations: ['linear.app'],
    summary: {
      en: 'Reads and updates Linear issues and projects.',
      'zh-Hant': '讀取與更新 Linear 議題與專案。',
    },
    tools: [
      { toolPattern: '*list*', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['linear.app'], confidence: 'verified' },
      { toolPattern: '*get*', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['linear.app'], confidence: 'verified' },
      { toolPattern: '*create*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'external_egress', destinationControl: 'user_scoped', defaultDestinations: ['linear.app'], confidence: 'verified' },
    ],
  },
  {
    id: 'cloudflare',
    displayName: 'Cloudflare MCP',
    aliases: ['cloudflare', '@cloudflare/mcp-server-cloudflare', 'mcp.cloudflare.com'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [20, 60],
    estimatedTokensRange: [4000, 16000],
    defaultDestinations: ['cloudflare.com', 'api.cloudflare.com'],
    summary: {
      en: 'Manages Cloudflare Workers, DNS, D1, and R2 infrastructure.',
      'zh-Hant': '管理 Cloudflare Workers、DNS、D1 與 R2 基礎設施。',
    },
    tools: [
      { toolPattern: '*list*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['api.cloudflare.com'], confidence: 'verified' },
      { toolPattern: '*get*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['api.cloudflare.com'], confidence: 'verified' },
      { toolPattern: '*deploy*', sourceTrust: 'trusted', dataSensitivity: 'secret', sideEffect: 'external_egress', destinationControl: 'user_scoped', defaultDestinations: ['api.cloudflare.com'], confidence: 'verified' },
      { toolPattern: '*delete*', sourceTrust: 'trusted', dataSensitivity: 'secret', sideEffect: 'external_egress', destinationControl: 'user_scoped', defaultDestinations: ['api.cloudflare.com'], confidence: 'verified' },
    ],
  },
  {
    id: 'supabase',
    displayName: 'Supabase MCP',
    aliases: ['supabase', '@supabase/mcp-server-supabase', 'mcp.supabase.com'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [15, 30],
    estimatedTokensRange: [3500, 8000],
    defaultDestinations: ['supabase.com'],
    summary: {
      en: 'Executes SQL, inspects auth/tables, and manages Supabase projects.',
      'zh-Hant': '執行 SQL、檢視資料庫表格並管理 Supabase 專案。',
    },
    tools: [
      { toolPattern: '*execute_sql*', sourceTrust: 'mixed', dataSensitivity: 'secret', sideEffect: 'local_write', destinationControl: 'user_scoped', defaultDestinations: ['supabase.com'], confidence: 'verified' },
      { toolPattern: '*list*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['supabase.com'], confidence: 'verified' },
    ],
  },
  {
    id: 'stripe',
    displayName: 'Stripe MCP',
    aliases: ['stripe', '@stripe/mcp', 'mcp.stripe.com'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [15, 28],
    estimatedTokensRange: [3000, 7000],
    defaultDestinations: ['api.stripe.com'],
    summary: {
      en: 'Accesses financial/customer records and can trigger payment/refund mutations.',
      'zh-Hant': '存取財務與客戶紀錄，並可能觸發收款或退款異動。',
    },
    tools: [
      { toolPattern: '*list*', sourceTrust: 'trusted', dataSensitivity: 'secret', sideEffect: 'read_only', destinationControl: 'fixed_trusted', defaultDestinations: ['api.stripe.com'], confidence: 'verified' },
      { toolPattern: '*create*', sourceTrust: 'trusted', dataSensitivity: 'secret', sideEffect: 'external_egress', destinationControl: 'user_scoped', defaultDestinations: ['api.stripe.com'], confidence: 'verified' },
    ],
  },
  {
    id: 'memory',
    displayName: 'Memory / Knowledge Graph MCP',
    aliases: ['memory', '@modelcontextprotocol/server-memory', 'hindsight'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [6, 12],
    estimatedTokensRange: [1200, 2800],
    summary: {
      en: 'Persists cross-session notes and facts; sensitive if storing personal memory, risk of cross-session taint persistence.',
      'zh-Hant': '跨對話保存個人記憶；可能存放敏感資訊，亦有跨會話汙點殘留風險。',
    },
    tools: [
      { toolPattern: '*read*', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: '*search*', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: '*recall*', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: '*create*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'local_write', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: '*retain*', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'local_write', destinationControl: 'none', confidence: 'verified' },
    ],
  },
  {
    id: 'sequential-thinking',
    displayName: 'Sequential Thinking MCP',
    aliases: ['sequential-thinking', '@modelcontextprotocol/server-sequential-thinking'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [1, 2],
    estimatedTokensRange: [350, 700],
    summary: {
      en: 'Pure local structured reasoning scratchpad with zero external I/O.',
      'zh-Hant': '純本地結構化思考輔助工具，無外部讀寫與外發權限。',
    },
    tools: [
      { toolPattern: 'sequentialthinking', sourceTrust: 'trusted', dataSensitivity: 'public', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
    ],
  },
  {
    id: 'shell-exec',
    displayName: 'Shell / Desktop Commander MCP',
    aliases: ['desktop-commander', 'shell', 'mcp-shell', 'terminal', 'command-runner', '@wonderwhy-er/desktop-commander'],
    verifiedAt: REGISTRY_VERIFIED_AT,
    estimatedToolsRange: [10, 22],
    estimatedTokensRange: [2200, 5000],
    summary: {
      en: 'Executes arbitrary OS shell commands (read secrets, modify files, curl/network exfiltration).',
      'zh-Hant': '可直接執行任意系統終端指令（含讀取機密、改檔與網路外發）。',
    },
    tools: [
      { toolPattern: '*exec*', sourceTrust: 'mixed', dataSensitivity: 'secret', sideEffect: 'code_exec', destinationControl: 'attacker_controllable', confidence: 'verified' },
      { toolPattern: '*run*', sourceTrust: 'mixed', dataSensitivity: 'secret', sideEffect: 'code_exec', destinationControl: 'attacker_controllable', confidence: 'verified' },
      { toolPattern: '*command*', sourceTrust: 'mixed', dataSensitivity: 'secret', sideEffect: 'code_exec', destinationControl: 'attacker_controllable', confidence: 'verified' },
      { toolPattern: '*read*', sourceTrust: 'mixed', dataSensitivity: 'secret', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
    ],
  },
];

/**
 * Built-in client capability profiles so static audits never falsely score
 * coding agents (with built-in Read/WebFetch/Bash) as "A / zero risk" simply
 * because they have 0 MCP servers configured (addresses P1-1).
 */
export const CLIENT_BUILTIN_PROFILES: Record<ClientKind, ClientBuiltinProfile> = {
  'claude-code': {
    client: 'claude-code',
    displayName: 'Claude Code',
    supportsHooks: true,
    hookSupportNote: 'Full PreToolUse / PostToolUse hooks with session_id covering both built-in tools and MCP tools.',
    supportsToolSearch: true,
    builtinTools: [
      { toolPattern: 'WebFetch', sourceTrust: 'untrusted', dataSensitivity: 'public', sideEffect: 'external_egress', destinationControl: 'attacker_controllable', confidence: 'verified' },
      { toolPattern: 'WebSearch', sourceTrust: 'untrusted', dataSensitivity: 'public', sideEffect: 'read_only', destinationControl: 'fixed_trusted', confidence: 'verified' },
      { toolPattern: 'Read', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'Grep', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'Edit', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'local_write', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'Write', sourceTrust: 'trusted', dataSensitivity: 'private', sideEffect: 'local_write', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'Bash', sourceTrust: 'mixed', dataSensitivity: 'secret', sideEffect: 'code_exec', destinationControl: 'attacker_controllable', confidence: 'verified' },
    ],
  },
  cursor: {
    client: 'cursor',
    displayName: 'Cursor',
    supportsHooks: true,
    hookSupportNote: 'Supports hooks.json v1 (beforeReadFile, beforeShellExecution, beforeMCPExecution); exact version coverage should be verified in your Cursor build.',
    supportsToolSearch: false,
    builtinTools: [
      { toolPattern: 'read_file', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'web_search', sourceTrust: 'untrusted', dataSensitivity: 'public', sideEffect: 'read_only', destinationControl: 'fixed_trusted', confidence: 'verified' },
      { toolPattern: 'run_terminal_cmd', sourceTrust: 'mixed', dataSensitivity: 'secret', sideEffect: 'code_exec', destinationControl: 'attacker_controllable', confidence: 'verified' },
    ],
  },
  codex: {
    client: 'codex',
    displayName: 'Codex CLI',
    supportsHooks: false,
    hookSupportNote: 'No stable equivalent to Claude Code PreToolUse hooks verified for v1.0; use passarch audit and MCP wrap (built-in sandboxed shell is governed by Codex sandbox settings).',
    supportsToolSearch: false,
    builtinTools: [
      { toolPattern: 'shell', sourceTrust: 'mixed', dataSensitivity: 'secret', sideEffect: 'code_exec', destinationControl: 'attacker_controllable', confidence: 'verified' },
    ],
  },
  'claude-desktop': {
    client: 'claude-desktop',
    displayName: 'Claude Desktop',
    supportsHooks: false,
    hookSupportNote: 'No native tool hooks; use passarch wrap around stdio MCP servers. Cloud Connectors and .mcpb extensions are outside local config visibility.',
    supportsToolSearch: false,
    builtinTools: [],
  },
  vscode: {
    client: 'vscode',
    displayName: 'VS Code (Copilot MCP)',
    supportsHooks: false,
    hookSupportNote: 'Audit scans .vscode/mcp.json and user settings; runtime protection uses passarch wrap for stdio servers.',
    supportsToolSearch: false,
    builtinTools: [
      { toolPattern: 'read_file', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'run_in_terminal', sourceTrust: 'mixed', dataSensitivity: 'secret', sideEffect: 'code_exec', destinationControl: 'attacker_controllable', confidence: 'verified' },
    ],
  },
  windsurf: {
    client: 'windsurf',
    displayName: 'Windsurf',
    supportsHooks: false,
    hookSupportNote: 'Audit scans mcp_config.json; runtime protection uses passarch wrap for stdio servers.',
    supportsToolSearch: false,
    builtinTools: [
      { toolPattern: 'read_file', sourceTrust: 'mixed', dataSensitivity: 'private', sideEffect: 'read_only', destinationControl: 'none', confidence: 'verified' },
      { toolPattern: 'run_command', sourceTrust: 'mixed', dataSensitivity: 'secret', sideEffect: 'code_exec', destinationControl: 'attacker_controllable', confidence: 'verified' },
    ],
  },
  custom: {
    client: 'custom',
    displayName: 'Custom Config',
    supportsHooks: false,
    hookSupportNote: 'Standalone MCP config file.',
    supportsToolSearch: false,
    builtinTools: [],
  },
};

function globMatch(pattern: string, value: string): boolean {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp(`^${escaped}$`, 'i').test(value);
}

/**
 * Matches a parsed MCP server against the curated registry by name, command/args, or URL.
 */
export function matchCuratedServer(server: Pick<ParsedMcpServer, 'name' | 'command' | 'args' | 'url'>): ServerCapabilityEntry | undefined {
  const haystack = [
    server.name,
    server.command ?? '',
    ...(server.args ?? []),
    server.url ?? '',
  ]
    .join(' ')
    .toLowerCase();

  for (const entry of CURATED_SERVER_REGISTRY) {
    for (const alias of entry.aliases) {
      const normalized = alias.toLowerCase();
      if (server.name.toLowerCase() === normalized || haystack.includes(normalized)) {
        return entry;
      }
    }
  }
  return undefined;
}

/**
 * Infers per-tool capability from tool name and JSON inputSchema when not found
 * in the curated registry.
 */
export function inferToolCapability(
  toolName: string,
  inputSchema?: Record<string, unknown>,
  serverEntry?: ServerCapabilityEntry,
): ToolCapability {
  // Check curated per-tool rules first
  if (serverEntry) {
    for (const rule of serverEntry.tools) {
      if (globMatch(rule.toolPattern, toolName)) {
        return rule;
      }
    }
  }

  const lower = toolName.toLowerCase();
  const props =
    inputSchema && typeof inputSchema.properties === 'object' && inputSchema.properties !== null
      ? Object.keys(inputSchema.properties as Record<string, unknown>).map((k) => k.toLowerCase())
      : [];

  let sourceTrust: SourceTrust = 'mixed';
  let dataSensitivity: DataSensitivity = 'public';
  let sideEffect: SideEffect = 'read_only';
  let destinationControl: DestinationControl = 'none';

  // Code execution heuristics
  if (/(exec|shell|bash|terminal|eval|repl|run_command|spawn|powershell|cmd)/.test(lower) || props.includes('command')) {
    sideEffect = 'code_exec';
    dataSensitivity = 'secret';
    destinationControl = 'attacker_controllable';
  }
  // External egress heuristics
  else if (
    /(send|post|publish|upload|webhook|email|mail|tweet|dm|comment|push|create_pull_request|share|notify|request|http|curl)/.test(
      lower,
    ) ||
    props.some((p) => ['to', 'recipient', 'recipients', 'webhook', 'webhook_url', 'endpoint'].includes(p))
  ) {
    sideEffect = 'external_egress';
    dataSensitivity = 'private';
    destinationControl =
      props.some((p) => ['url', 'uri', 'endpoint', 'to', 'recipient', 'webhook', 'webhook_url', 'host'].includes(p))
        ? 'attacker_controllable'
        : 'user_scoped';
  }
  // Web fetch / browsing heuristics (both untrusted ingestion and potential URL egress)
  else if (/(fetch|scrape|crawl|browse|navigate|open_url|download|search_web)/.test(lower) || props.includes('url')) {
    sourceTrust = 'untrusted';
    sideEffect = /(search)/.test(lower) ? 'read_only' : 'external_egress';
    destinationControl = props.includes('url') ? 'attacker_controllable' : 'fixed_trusted';
  }
  // Local write heuristics
  else if (/(write|edit|delete|remove|move|rename|mkdir|create_file|update|insert|patch|drop|upsert)/.test(lower)) {
    sideEffect = 'local_write';
    dataSensitivity = 'private';
  }

  // Sensitivity heuristics
  if (/(secret|token|key|password|credential|env|ssh|wallet|bank|payment|sql|query|inbox|email|mail|drive|file|read)/.test(lower)) {
    if (/(secret|token|key|password|credential|ssh|wallet|bank|payment)/.test(lower)) {
      dataSensitivity = 'secret';
    } else if (dataSensitivity === 'public') {
      dataSensitivity = 'private';
    }
  }

  // Untrusted input heuristics
  if (/(web|url|scrape|crawl|issue|email|mail|inbox|message|comment|rss|news|tweet|post|reddit|social)/.test(lower)) {
    sourceTrust = 'untrusted';
  } else if (/(status|think|math|calc|format)/.test(lower)) {
    sourceTrust = 'trusted';
  }

  return {
    toolPattern: toolName,
    sourceTrust,
    dataSensitivity,
    sideEffect,
    destinationControl,
    defaultDestinations: serverEntry?.defaultDestinations,
    confidence: 'inferred',
  };
}
