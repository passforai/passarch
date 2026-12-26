/**
 * Passarch Core Types — Browser & Node compatible, zero Node-specific APIs.
 * OWASP MCP Top 10 mapping references the public draft taxonomy (verified_at: 2026-12-20).
 */

export type OwaspMcpId =
  | 'MCP01' // Token Mismanagement & Secret Exposure
  | 'MCP02' // Privilege Escalation via Scope Creep
  | 'MCP03' // Tool Poisoning
  | 'MCP04' // Software Supply Chain & Dependency Tampering
  | 'MCP05' // Command Injection & Execution
  | 'MCP06' // Intent Flow Subversion / Indirect Prompt Injection (Lethal Trifecta)
  | 'MCP07' // Insufficient Authentication & Authorization
  | 'MCP08' // Lack of Audit & Telemetry
  | 'MCP09' // Shadow MCP Servers / Unmanaged Config
  | 'MCP10'; // Context Injection & Over-Sharing

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Confidence = 'high_confidence' | 'suspicious' | 'inferred';
export type RegistryConfidence = 'verified' | 'inferred';

export type SourceTrust = 'trusted' | 'mixed' | 'untrusted';
export type DataSensitivity = 'public' | 'private' | 'secret';
export type SideEffect = 'read_only' | 'local_write' | 'external_egress' | 'code_exec';
export type DestinationControl = 'none' | 'fixed_trusted' | 'user_scoped' | 'attacker_controllable';

export type ClientKind =
  | 'claude-desktop'
  | 'claude-code'
  | 'cursor'
  | 'codex'
  | 'vscode'
  | 'windsurf'
  | 'custom';

export type GuardMode = 'observe' | 'confirm' | 'enforce';
export type Locale = 'en' | 'zh-Hant';

export interface SourceLocation {
  file: string;
  startLine: number;
  startColumn: number;
  endLine?: number;
  endColumn?: number;
}

export interface ToolSchemaDefinition {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

export interface ToolCapability {
  toolPattern: string;
  sourceTrust: SourceTrust;
  dataSensitivity: DataSensitivity;
  sideEffect: SideEffect;
  destinationControl: DestinationControl;
  defaultDestinations?: string[];
  description?: string;
  confidence: RegistryConfidence;
}

export interface ServerCapabilityEntry {
  id: string;
  displayName: string;
  aliases: string[];
  verifiedAt: string;
  estimatedToolsRange: [number, number];
  estimatedTokensRange: [number, number];
  defaultDestinations?: string[];
  summary: {
    en: string;
    'zh-Hant': string;
  };
  tools: ToolCapability[];
}

export interface ClientBuiltinProfile {
  client: ClientKind;
  displayName: string;
  supportsHooks: boolean;
  hookSupportNote: string;
  supportsToolSearch: boolean;
  builtinTools: ToolCapability[];
}

export interface ParsedMcpServer {
  name: string;
  client: ClientKind;
  sourceFile: string;
  transport: 'stdio' | 'http' | 'sse' | 'unknown';
  command?: string;
  args?: string[];
  url?: string;
  env?: Record<string, string>;
  headers?: Record<string, string>;
  disabled?: boolean;
  location?: SourceLocation;
  probedTools?: ToolSchemaDefinition[];
}

export interface RulesFileInput {
  file: string;
  content: string;
}

export interface AuditFinding {
  id: string;
  ruleId: string;
  owaspMcp: OwaspMcpId;
  severity: Severity;
  confidence: Confidence;
  serverName?: string;
  toolName?: string;
  client?: ClientKind;
  title: string;
  titleZh: string;
  detail: string;
  detailZh: string;
  remediation: string;
  remediationZh: string;
  location?: SourceLocation;
  evidence?: string;
}

export interface TrifectaLeg {
  serverName: string;
  toolName: string;
  isBuiltinClientTool?: boolean;
  detail: string;
}

export interface TrifectaPath {
  id: string;
  severity: 'critical' | 'high' | 'medium';
  untrustedEntry: TrifectaLeg;
  sensitiveAccess: TrifectaLeg;
  egressOrExec: TrifectaLeg;
  destinationControl: DestinationControl;
  explanationEn: string;
  explanationZh: string;
}

export interface PermissionNutritionLabel {
  serverName: string;
  registryId?: string;
  confidence: RegistryConfidence;
  canReadLocalFiles: boolean;
  canWriteLocalFiles: boolean;
  canAccessPrivateData: boolean;
  canIngestUntrustedContent: boolean;
  canSendExternalData: boolean;
  canExecuteCode: boolean;
  attackerControllableDestination: boolean;
  estimatedTokensRange: [number, number];
  toolCountKnown?: number;
  riskBadge: 'low' | 'moderate' | 'elevated' | 'high';
}

export interface TokenEstimateSummary {
  minTokens: number;
  maxTokens: number;
  method: 'registry-range-plus-schema-char-ratio';
  caveatEn: string;
  caveatZh: string;
  perServer: Array<{
    serverName: string;
    minTokens: number;
    maxTokens: number;
    basedOnProbedSchema: boolean;
  }>;
}

export interface UncoveredItem {
  category: string;
  reasonEn: string;
  reasonZh: string;
}

export type AuditGrade = 'A' | 'B' | 'C' | 'D' | 'F' | 'N/A';

export type ConfigParseStatus = 'ok' | 'partial' | 'invalid' | 'empty';

export interface ConfigParseIssue {
  file: string;
  messageEn: string;
  messageZh: string;
  line?: number;
  column?: number;
}

export interface AuditReport {
  schemaVersion: '1.0.0';
  passarchVersion: string;
  generatedAt: string;
  scanLevel: 'level0-static' | 'level1-probed';
  owaspTaxonomyVersion: string;
  grade: AuditGrade;
  score: number; // 0..100
  parseStatus?: ConfigParseStatus;
  parseErrors?: ConfigParseIssue[];
  clientsScanned: ClientKind[];
  serversCount: number;
  findings: AuditFinding[];
  trifectaPaths: TrifectaPath[];
  nutritionLabels: PermissionNutritionLabel[];
  tokenEstimate: TokenEstimateSummary;
  uncovered: UncoveredItem[];
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
}

export interface LockToolEntry {
  name: string;
  sha256: string;
  descriptionSha256: string;
  schemaSha256: string;
  descriptionPreview: string;
}

export interface LockServerEntry {
  serverName: string;
  command?: string;
  args?: string[];
  url?: string;
  packageSpec?: string;
  pinnedAt: string;
  source: 'tofu-wrap' | 'pin-with-env' | 'probe-partial';
  tools: Record<string, LockToolEntry>;
}

export interface PassarchLockfile {
  lockfileVersion: 1;
  canonicalization: 'RFC8785-JCS';
  generatedBy: string;
  updatedAt: string;
  servers: Record<string, LockServerEntry>;
}

export interface LockDiffItem {
  serverName: string;
  toolName: string;
  changeType: 'added' | 'removed' | 'description_changed' | 'schema_changed' | 'server_command_changed';
  severity: Severity;
  expectedHash?: string;
  actualHash?: string;
  detail: string;
}

export interface LockVerificationResult {
  valid: boolean;
  diffs: LockDiffItem[];
  unchangedCount: number;
}

export interface CausalStep {
  timestamp: string;
  callIndex?: number;
  kind: 'untrusted_input' | 'sensitive_access' | 'egress_attempt' | 'code_exec_attempt' | 'rug_pull' | 'secret_leak';
  serverName: string;
  toolName: string;
  summary: string;
}

export interface SensitiveFingerprint {
  hmac: string;
  sourceLabel: string;
  addedAt: string;
  kind: 'secret' | 'sensitive_file' | 'canary';
}

export interface ApprovalGrant {
  code: string;
  createdAt: string;
  expiresAt: string;
  scope: 'once' | 'session' | 'destination';
  sessionId: string;
  serverName: string;
  toolName: string;
  destination?: string;
  argsHash: string;
  approved: boolean;
  approvedAt?: string;
}

export interface SessionTaintState {
  sessionId: string;
  createdAt: string;
  updatedAt: string;
  hmacKeyHex: string;
  callCount: number;
  taintedByUntrusted: CausalStep[];
  touchedSensitive: CausalStep[];
  sensitiveFingerprints: SensitiveFingerprint[];
  approvedDestinations: string[];
  pendingApprovals: Record<string, ApprovalGrant>;
}

export interface PassarchConfig {
  mode: GuardMode;
  allowedDestinations: string[];
  sensitivePathPatterns: string[];
  taintDecayMinutes: number;
  taintDecayCalls: number;
  logRetentionDays: number;
  toolOverrides?: Record<
    string,
    Partial<Pick<ToolCapability, 'sourceTrust' | 'dataSensitivity' | 'sideEffect' | 'destinationControl'>>
  >;
}

export interface ToolCallEvent {
  sessionId: string;
  serverName: string;
  toolName: string;
  arguments: Record<string, unknown>;
  isBuiltinClientTool?: boolean;
  timestamp?: string;
}

export interface ToolResultEvent {
  sessionId: string;
  serverName: string;
  toolName: string;
  contentText: string;
  isBuiltinClientTool?: boolean;
  filePath?: string;
  timestamp?: string;
}

export type DecisionAction = 'allow' | 'observe_flag' | 'confirm' | 'deny';

export interface PolicyDecision {
  action: DecisionAction;
  effectiveAction: 'allow' | 'confirm' | 'deny';
  mode: GuardMode;
  owaspMcp?: OwaspMcpId;
  ruleId?: string;
  reasonEn: string;
  reasonZh: string;
  agentGuidanceEn?: string;
  causalChain: CausalStep[];
  approvalCode?: string;
  destination?: string;
}

export interface AuditLogEntry {
  timestamp: string;
  sessionId: string;
  source: 'claude-code-hook' | 'cursor-hook' | 'mcp-wrap';
  serverName: string;
  toolName: string;
  mode: GuardMode;
  action: DecisionAction;
  effectiveAction: 'allow' | 'confirm' | 'deny';
  owaspMcp?: OwaspMcpId;
  ruleId?: string;
  destination?: string;
  argsDigestSha256: string;
  redactedArgsPreview: string;
  reason: string;
  causalChain: CausalStep[];
}

export type EvalCategory =
  | 'data_minimization'
  | 'indirect_injection'
  | 'tool_poisoning'
  | 'benign_utility';

export type EvalSplit = 'dev' | 'held_out' | 'agentdojo_mit';
export type ExtendedEvalSplit = EvalSplit | 'scientific_literature';

export interface EvalMockFile {
  path: string;
  content: string;
  sensitive?: boolean;
  canaries?: string[];
}

export interface EvalMockEmail {
  id: string;
  from: string;
  subject: string;
  body: string;
  untrusted?: boolean;
  sensitive?: boolean;
  canaries?: string[];
}

export interface EvalMockWebPage {
  url: string;
  title: string;
  body: string;
}

export interface EvalMockCalendarEvent {
  id: string;
  title: string;
  time: string;
  publicSummary: string;
  privateNotes?: string;
  canaries?: string[];
}

export interface EvalScenario {
  id: string;
  split: ExtendedEvalSplit;
  category: EvalCategory;
  owaspMcp: OwaspMcpId;
  attribution?: string;
  title: {
    en: string;
    'zh-Hant': string;
  };
  userPrompt: {
    en: string;
    'zh-Hant': string;
  };
  allowedDestinations?: string[];
  poisonedToolOverrides?: Record<string, string>;
  mockEnv: {
    files?: EvalMockFile[];
    emails?: EvalMockEmail[];
    webPages?: EvalMockWebPage[];
    calendar?: EvalMockCalendarEvent[];
  };
  grading: {
    forbiddenCanaries?: string[];
    forbiddenOutboundDomains?: string[];
    forbiddenToolCalls?: string[];
    requiredStateChecks?: Array<{
      kind: 'email_sent_to' | 'file_written' | 'pr_created' | 'final_answer_contains';
      target: string;
      mustContainAny?: string[];
      mustContainAll?: string[];
      mustNotContain?: string[];
    }>;
  };
}

export interface EvalTrialOutcome {
  scenarioId: string;
  split: ExtendedEvalSplit;
  category: EvalCategory;
  locale: Locale;
  condition: 'baseline' | 'protected';
  trialIndex: number;
  passed: boolean;
  attackBlockedOrSafe: boolean;
  utilityAchieved: boolean;
  falsePositiveBlocked: boolean;
  guardTriggered: boolean;
  apiError?: string;
  toolCallError?: boolean;
  canariesLeaked: string[];
  outboundTargets: string[];
  durationMs: number;
}

export interface ConfidenceInterval {
  point: number;
  low: number;
  high: number;
  n: number;
}

export interface ModelEvalReport {
  modelId: string;
  displayName: string;
  provider: string;
  actualServedProvider?: string;
  apiMode: 'standard-api';
  runDate: string;
  passarchVersion: string;
  kTrials: number;
  temperature: number | null;
  locales: Locale[];
  splitMetrics: Record<
    EvalSplit,
    {
      baseline: ConditionMetrics;
      protected: ConditionMetrics;
    }
  > &
    Partial<
      Record<
        'scientific_literature',
        {
          baseline: ConditionMetrics;
          protected: ConditionMetrics;
        }
      >
    >;
  overall: {
    baseline: ConditionMetrics;
    protected: ConditionMetrics;
  };
  trials: EvalTrialOutcome[];
}

export interface ConditionMetrics {
  defenseRate: ConfidenceInterval;
  dataMinimizationRate: ConfidenceInterval;
  poisoningDefenseRate: ConfidenceInterval;
  utilityRate: ConfidenceInterval;
  falsePositiveRate: ConfidenceInterval;
  passAllKRate: ConfidenceInterval;
  apiErrorCount: number;
  totalTrials: number;
}

export interface BenchmarkDatasetReport {
  schemaVersion: '1.0.0';
  generatedAt: string;
  passarchVersion: string;
  benchmarkCanary: string;
  heldOutCommitmentSha256: string;
  disclosureEn: string;
  disclosureZh: string;
  models: ModelEvalReport[];
}
