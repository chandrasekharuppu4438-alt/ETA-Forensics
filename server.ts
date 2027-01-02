import 'dotenv/config';
import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { GoogleGenAI } from '@google/genai';
import express from 'express';
import {
  checkMongoHealth,
  closeMongo,
  connectMongo,
  isMongoConfigured,
  redactMongoUri,
} from './backend/mongo.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT || 3000);
const STAGING_DIR = path.resolve(__dirname, 'data', 'processed', '_staging');
const UPLOAD_ROOT = path.resolve(__dirname, 'data', 'uploads');
const REPORTS_ROOT = process.env.ETA_REPORTS_DIR
  ? path.resolve(process.env.ETA_REPORTS_DIR)
  : path.resolve(__dirname, 'data', 'reports');
const SYNTHETIC_RESULTS_PATH = path.resolve(__dirname, 'data', 'synthetic', 'experimental_results.json');
const FIGURES_ROOT = path.resolve(__dirname, 'docs', 'figures');

type InvestigationCliCommand =
  | 'generate-id'
  | 'list'
  | 'create'
  | 'get'
  | 'update'
  | 'update-status'
  | 'delete';

type EvidenceCliCommand = 'summary' | 'list' | 'get' | 'ingest' | 'verify' | 'download-info';

type ExtractionCliCommand = 'summary' | 'run' | 'events' | 'runs';

type AnchorCliCommand =
  | 'detect'
  | 'import'
  | 'list'
  | 'get'
  | 'summary'
  | 'offsets'
  | 'correlations';

type TemporalCliCommand =
  | 'run'
  | 'summary'
  | 'windows'
  | 'boundaries'
  | 'anomalies'
  | 'review-anomaly'
  | 'clock-model'
  | 'runs';

type NtfsCliCommand =
  | 'run'
  | 'summary'
  | 'findings'
  | 'finding-detail'
  | 'runs'
  | 'correlations'
  | 'review-finding';

type MlCliCommand =
  | 'train'
  | 'predict'
  | 'summary'
  | 'predictions'
  | 'prediction-detail'
  | 'review-prediction'
  | 'models'
  | 'runs'
  | 'features'
  | 'correlations';

type TimelineCliCommand =
  | 'summary'
  | 'events'
  | 'event-detail'
  | 'related'
  | 'boundaries'
  | 'sources'
  | 'export';

type KnowledgeCliCommand =
  | 'list-categories'
  | 'create-category'
  | 'upload'
  | 'list-documents'
  | 'get-document'
  | 'verify-document'
  | 'update-document'
  | 'delete-document'
  | 'index'
  | 'index-status'
  | 'chat'
  | 'prepare-chat'
  | 'finalize-chat'
  | 'list-conversations'
  | 'get-conversation'
  | 'delete-conversation'
  | 'get-source';

type InvestigationAICliCommand =
  | 'dashboard'
  | 'summary'
  | 'recommendations'
  | 'prepare-chat'
  | 'finalize-chat'
  | 'chat'
  | 'list-sessions'
  | 'get-session'
  | 'clear-session'
  | 'list-explanations'
  | 'get-explanation'
  | 'review-explanation';

type ReportCliCommand =
  | 'validate'
  | 'preview'
  | 'generate'
  | 'list'
  | 'details'
  | 'download-info'
  | 'verify'
  | 'review';

interface CliResult {
  statusCode: number;
  body: Record<string, unknown>;
}

const ERROR_CODE_TO_HTTP: Record<string, number> = {
  VALIDATION_ERROR: 400,
  PATH_TRAVERSAL: 400,
  SECURITY_VIOLATION: 403,
  DUPLICATE_ID: 409,
  DUPLICATE_EVIDENCE: 409,
  NOT_FOUND: 404,
  INTERNAL_ERROR: 500,
};

let cachedGeminiClient: GoogleGenAI | null = null;
function getServerGeminiClient(): GoogleGenAI | null {
  const apiKey = (process.env.GEMINI_API_KEY || '').trim();
  if (!apiKey) return null;
  if (!cachedGeminiClient) {
    cachedGeminiClient = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    });
  }
  return cachedGeminiClient;
}

async function generateGroundedGeminiAnswer(
  systemInstruction: string,
  userPrompt: string
): Promise<{ text: string; model: string }> {
  const client = getServerGeminiClient();
  if (!client) {
    throw new Error('GEMINI_API_KEY is not configured in the server environment.');
  }
  const model = (process.env.ETA_GEMINI_MODEL || 'gemini-helium').trim() || 'gemini-helium';
  const interaction = await client.interactions.create({
    model,
    input: userPrompt,
    system_instruction: systemInstruction,
    store: false,
  });
  const text = typeof interaction.output_text === 'string' ? interaction.output_text.trim() : '';
  if (!text) {
    throw new Error('Gemini model returned an empty response.');
  }
  return { text, model };
}

function createRateLimiter(maxRequests: number, windowMs: number) {
  const buckets = new Map<string, number[]>();
  return (req: express.Request, res: express.Response, next: express.NextFunction) => {
    const ip = req.ip || req.socket.remoteAddress || 'local';
    const now = Date.now();
    const hits = (buckets.get(ip) || []).filter((ts) => now - ts < windowMs);
    if (hits.length >= maxRequests) {
      res.status(429).json({
        error: 'Rate limit exceeded for Forensic Knowledge Assistant endpoint. Please wait briefly and retry.',
        code: 'RATE_LIMITED',
      });
      return;
    }
    hits.push(now);
    buckets.set(ip, hits);
    next();
  };
}

function safeDecodeHeader(value: string | string[] | undefined): string {
  const raw = Array.isArray(value) ? value[0] : value;
  if (!raw) return '';
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

async function queryPythonDatabaseStatus() {
  const { stdout } = await execFileAsync('python3', ['-m', 'database', '--status-json'], {
    cwd: __dirname,
    timeout: 10000,
    maxBuffer: 1024 * 1024,
  });
  return JSON.parse(stdout);
}

function runPythonJsonCli(
  moduleName:
    | 'database.cli'
    | 'database.evidence_cli'
    | 'database.extraction_cli'
    | 'database.anchor_cli'
    | 'database.temporal_cli'
    | 'database.ntfs_cli'
    | 'database.ml_cli'
    | 'database.timeline_cli'
    | 'database.knowledge_cli'
    | 'database.investigation_ai_cli'
    | 'database.report_cli',
  command:
    | InvestigationCliCommand
    | EvidenceCliCommand
    | ExtractionCliCommand
    | AnchorCliCommand
    | TemporalCliCommand
    | NtfsCliCommand
    | MlCliCommand
    | TimelineCliCommand
    | KnowledgeCliCommand
    | InvestigationAICliCommand
    | ReportCliCommand,
  payload: Record<string, unknown> = {}
): Promise<CliResult> {
  return new Promise((resolve, reject) => {
    const child = spawn('python3', ['-m', moduleName, command], {
      cwd: __dirname,
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    const maxBytes = 16 * 1024 * 1024;
    const timer = setTimeout(() => {
      child.kill('SIGTERM');
      reject(new Error('Database operation timed out.'));
    }, 30000);

    child.stdout.on('data', (chunk: Buffer) => {
      if (stdout.length < maxBytes) {
        stdout += chunk.toString('utf8');
      }
    });

    child.stderr.on('data', (chunk: Buffer) => {
      if (stderr.length < maxBytes) {
        stderr += chunk.toString('utf8');
      }
    });

    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });

    child.on('close', (exitCode) => {
      clearTimeout(timer);
      try {
        const parsed = stdout.trim() ? (JSON.parse(stdout) as Record<string, unknown>) : {};
        if (exitCode === 0) {
          resolve({ statusCode: 200, body: parsed });
          return;
        }
        const code = typeof parsed.code === 'string' ? parsed.code : 'INTERNAL_ERROR';
        const httpStatus = ERROR_CODE_TO_HTTP[code] ?? 500;
        resolve({
          statusCode: httpStatus,
          body: {
            ...parsed,
            error: typeof parsed.error === 'string' ? parsed.error : stderr.trim() || 'Database error',
            code,
          },
        });
      } catch {
        reject(new Error(stderr.trim() || 'Invalid response from Python SQLite repository'));
      }
    });

    child.stdin.write(JSON.stringify(payload));
    child.stdin.end();
  });
}

async function startServer() {
  const app = express();
  const defaultJsonParser = express.json({ limit: '64kb' });
  app.use((req, res, next) => {
    if (
      req.path === '/api/anchors/import' ||
      req.path === '/api/knowledge/documents/upload'
    ) {
      next();
      return;
    }
    defaultJsonParser(req, res, next);
  });

  app.get('/api/system/status', async (_req, res) => {
    try {
      const [status, mongoHealth] = await Promise.all([
        queryPythonDatabaseStatus(),
        checkMongoHealth(),
      ]);
      res.json({
        ...status,
        mongodb: mongoHealth,
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Unable to query Python backend';
      res.status(500).json({ error: message });
    }
  });

  app.get('/api/system/mongodb/health', async (_req, res) => {
    const health = await checkMongoHealth();
    const statusCode = health.configured && !health.connected ? 503 : 200;
    res.status(statusCode).json(health);
  });

  app.get('/api/auth/firebase-config', (_req, res) => {
    res.json({
      apiKey: (process.env.VITE_FIREBASE_API_KEY || '').trim(),
      authDomain: (process.env.VITE_FIREBASE_AUTH_DOMAIN || '').trim(),
      projectId: (process.env.VITE_FIREBASE_PROJECT_ID || '').trim(),
      storageBucket: (process.env.VITE_FIREBASE_STORAGE_BUCKET || '').trim(),
      messagingSenderId: (process.env.VITE_FIREBASE_MESSAGING_SENDER_ID || '').trim(),
      appId: (process.env.VITE_FIREBASE_APP_ID || '').trim(),
    });
  });

  // Phase 2: Investigation Management API
  app.get('/api/investigations/generate-id', async (_req, res) => {
    try {
      const result = await runPythonJsonCli('database.cli', 'generate-id');
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to generate ID' });
    }
  });

  app.get('/api/investigations', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.cli', 'list', {
        search: typeof req.query.search === 'string' ? req.query.search : undefined,
        status: typeof req.query.status === 'string' ? req.query.status : undefined,
        case_type: typeof req.query.case_type === 'string' ? req.query.case_type : undefined,
        date_from: typeof req.query.date_from === 'string' ? req.query.date_from : undefined,
        date_to: typeof req.query.date_to === 'string' ? req.query.date_to : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to list investigations' });
    }
  });

  app.post('/api/investigations', async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const result = await runPythonJsonCli('database.cli', 'create', body);
      res.status(result.statusCode === 200 ? 201 : result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to create investigation' });
    }
  });

  app.get('/api/investigations/:id', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.cli', 'get', { investigation_id: req.params.id });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to fetch investigation' });
    }
  });

  app.patch('/api/investigations/:id', async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const result = await runPythonJsonCli('database.cli', 'update', {
        ...body,
        investigation_id: req.params.id,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to update investigation' });
    }
  });

  app.patch('/api/investigations/:id/status', async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const result = await runPythonJsonCli('database.cli', 'update-status', {
        ...body,
        investigation_id: req.params.id,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to update status' });
    }
  });

  app.delete('/api/investigations/:id', async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const result = await runPythonJsonCli('database.cli', 'delete', {
        ...body,
        investigation_id: req.params.id,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to delete investigation' });
    }
  });

  // Phase 3: Evidence Upload, Validation & SHA-256 Integrity API
  app.get('/api/evidence/summary', async (_req, res) => {
    try {
      const result = await runPythonJsonCli('database.evidence_cli', 'summary');
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load evidence summary' });
    }
  });

  app.get('/api/evidence', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.evidence_cli', 'list', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        category: typeof req.query.category === 'string' ? req.query.category : undefined,
        status: typeof req.query.status === 'string' ? req.query.status : undefined,
        search: typeof req.query.search === 'string' ? req.query.search : undefined,
        sort_by: typeof req.query.sort_by === 'string' ? req.query.sort_by : 'uploaded_at',
        sort_dir: typeof req.query.sort_dir === 'string' ? req.query.sort_dir : 'desc',
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to list evidence' });
    }
  });

  app.post(
    '/api/evidence/upload',
    express.raw({ type: 'application/octet-stream', limit: '50mb' }),
    async (req, res) => {
      let stagedPath = '';
      try {
        const buffer = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
        const investigationId = safeDecodeHeader(req.headers['x-investigation-id']);
        const originalFilename = safeDecodeHeader(req.headers['x-original-filename']);
        const declaredCategory = safeDecodeHeader(req.headers['x-evidence-category']) || 'auto';
        const actor = safeDecodeHeader(req.headers['x-actor']) || 'investigator';
        const notes = safeDecodeHeader(req.headers['x-notes']);
        const allowDuplicate = safeDecodeHeader(req.headers['x-allow-duplicate']).toLowerCase() === 'true';

        fs.mkdirSync(STAGING_DIR, { recursive: true });
        stagedPath = path.resolve(STAGING_DIR, `${crypto.randomUUID()}.stage`);
        if (!stagedPath.startsWith(STAGING_DIR + path.sep)) {
          res.status(400).json({ error: 'Invalid staging path', code: 'PATH_TRAVERSAL' });
          return;
        }
        fs.writeFileSync(stagedPath, buffer);

        const result = await runPythonJsonCli('database.evidence_cli', 'ingest', {
          staged_path: stagedPath,
          investigation_id: investigationId,
          original_filename: originalFilename,
          declared_category: declaredCategory,
          actor,
          notes,
          allow_duplicate: allowDuplicate,
        });
        res.status(result.statusCode === 200 ? 201 : result.statusCode).json(result.body);
      } catch (error) {
        res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to upload evidence' });
      } finally {
        if (stagedPath && fs.existsSync(stagedPath)) {
          try {
            fs.unlinkSync(stagedPath);
          } catch {
            // Best-effort staging cleanup
          }
        }
      }
    }
  );

  app.get('/api/evidence/:id', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.evidence_cli', 'get', { evidence_id: req.params.id });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to fetch evidence details' });
    }
  });

  app.post('/api/evidence/:id/verify', async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const result = await runPythonJsonCli('database.evidence_cli', 'verify', {
        evidence_id: req.params.id,
        actor: typeof body.actor === 'string' ? body.actor : 'investigator',
        notes: typeof body.notes === 'string' ? body.notes : '',
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to verify evidence' });
    }
  });

  app.get('/api/evidence/:id/download', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.evidence_cli', 'download-info', {
        evidence_id: req.params.id,
      });
      if (result.statusCode !== 200) {
        res.status(result.statusCode).json(result.body);
        return;
      }
      const targetPath = path.resolve(String(result.body.path || ''));
      const filename = String(result.body.filename || 'evidence.bin').replace(/["\r\n]/g, '_');
      const mimeType = String(result.body.mime_type || 'application/octet-stream');

      if (!targetPath.startsWith(UPLOAD_ROOT + path.sep) || !fs.existsSync(targetPath)) {
        res.status(403).json({ error: 'Evidence file path outside confined storage or unavailable.' });
        return;
      }
      res.setHeader('Content-Type', mimeType);
      res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      fs.createReadStream(targetPath).pipe(res);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to download evidence' });
    }
  });

  // Phase 4: Automated Forensic Artifact Extraction & Unified Event Normalization API
  app.get('/api/extraction/summary', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.extraction_cli', 'summary', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load extraction summary' });
    }
  });

  app.post('/api/extraction/run', async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const result = await runPythonJsonCli('database.extraction_cli', 'run', {
        investigation_id: typeof body.investigation_id === 'string' ? body.investigation_id : '',
        evidence_id: typeof body.evidence_id === 'string' ? body.evidence_id : '',
        parser_choice: typeof body.parser_choice === 'string' ? body.parser_choice : 'auto',
        actor: typeof body.actor === 'string' ? body.actor : 'investigator',
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to execute artifact extraction' });
    }
  });

  app.get('/api/extraction/events', async (req, res) => {
    try {
      const limitVal = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 200;
      const offsetVal = typeof req.query.offset === 'string' ? Number.parseInt(req.query.offset, 10) : 0;
      const result = await runPythonJsonCli('database.extraction_cli', 'events', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        evidence_id: typeof req.query.evidence_id === 'string' ? req.query.evidence_id : undefined,
        source_artifact: typeof req.query.source_artifact === 'string' ? req.query.source_artifact : undefined,
        event_type: typeof req.query.event_type === 'string' ? req.query.event_type : undefined,
        extraction_status: typeof req.query.extraction_status === 'string' ? req.query.extraction_status : undefined,
        search: typeof req.query.search === 'string' ? req.query.search : undefined,
        limit: Number.isFinite(limitVal) ? limitVal : 200,
        offset: Number.isFinite(offsetVal) ? offsetVal : 0,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to query extracted events' });
    }
  });

  app.get('/api/extraction/runs', async (req, res) => {
    try {
      const limitVal = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 50;
      const result = await runPythonJsonCli('database.extraction_cli', 'runs', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        evidence_id: typeof req.query.evidence_id === 'string' ? req.query.evidence_id : undefined,
        limit: Number.isFinite(limitVal) ? limitVal : 50,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load extraction history' });
    }
  });

  // Phase 5: Time-Anchor Identification, External Reference Validation & Correlation API
  app.post('/api/anchors/detect', async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const result = await runPythonJsonCli('database.anchor_cli', 'detect', {
        investigation_id: typeof body.investigation_id === 'string' ? body.investigation_id : '',
        event_ids: Array.isArray(body.event_ids) ? body.event_ids : undefined,
        matching_tolerance_seconds:
          typeof body.matching_tolerance_seconds === 'number' ? body.matching_tolerance_seconds : 300,
        conflict_threshold_seconds:
          typeof body.conflict_threshold_seconds === 'number' ? body.conflict_threshold_seconds : 15,
        actor: typeof body.actor === 'string' ? body.actor : 'investigator',
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to detect time anchors' });
    }
  });

  app.post('/api/anchors/import', express.json({ limit: '5mb' }), async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const result = await runPythonJsonCli('database.anchor_cli', 'import', {
        investigation_id: typeof body.investigation_id === 'string' ? body.investigation_id : '',
        content: typeof body.content === 'string' ? body.content : '',
        filename: typeof body.filename === 'string' ? body.filename : 'references.json',
        format: typeof body.format === 'string' ? body.format : 'auto',
        matching_tolerance_seconds:
          typeof body.matching_tolerance_seconds === 'number' ? body.matching_tolerance_seconds : 300,
        conflict_threshold_seconds:
          typeof body.conflict_threshold_seconds === 'number' ? body.conflict_threshold_seconds : 15,
        actor: typeof body.actor === 'string' ? body.actor : 'investigator',
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to import references' });
    }
  });

  app.get('/api/anchors/summary', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.anchor_cli', 'summary', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load anchor summary' });
    }
  });

  app.get('/api/anchors/offsets', async (req, res) => {
    try {
      const thresholdVal =
        typeof req.query.conflict_threshold_seconds === 'string'
          ? Number.parseFloat(req.query.conflict_threshold_seconds)
          : 15;
      const result = await runPythonJsonCli('database.anchor_cli', 'offsets', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        conflict_threshold_seconds: Number.isFinite(thresholdVal) ? thresholdVal : 15,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to compute clock offsets' });
    }
  });

  app.get('/api/anchors/correlations', async (req, res) => {
    try {
      const limitVal = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 300;
      const result = await runPythonJsonCli('database.anchor_cli', 'correlations', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        anchor_id: typeof req.query.anchor_id === 'string' ? req.query.anchor_id : undefined,
        classification: typeof req.query.classification === 'string' ? req.query.classification : undefined,
        limit: Number.isFinite(limitVal) ? limitVal : 300,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load anchor correlations' });
    }
  });

  app.get('/api/anchors', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.anchor_cli', 'list', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        anchor_type: typeof req.query.anchor_type === 'string' ? req.query.anchor_type : undefined,
        detection_status: typeof req.query.detection_status === 'string' ? req.query.detection_status : undefined,
        confidence_level: typeof req.query.confidence_level === 'string' ? req.query.confidence_level : undefined,
        search: typeof req.query.search === 'string' ? req.query.search : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to list time anchors' });
    }
  });

  app.get('/api/anchors/:id', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.anchor_cli', 'get', {
        anchor_id: req.params.id,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load time anchor details' });
    }
  });

  // Phase 6: Windowed Clock Offset, Drift, Temporal Boundary, Anomaly & Piecewise Clock Model API
  app.post('/api/temporal-analysis/run', async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const result = await runPythonJsonCli('database.temporal_cli', 'run', {
        investigation_id: typeof body.investigation_id === 'string' ? body.investigation_id : '',
        window_duration_seconds:
          typeof body.window_duration_seconds === 'number' ? body.window_duration_seconds : 3600,
        overlap_seconds: typeof body.overlap_seconds === 'number' ? body.overlap_seconds : 0,
        min_anchor_count: typeof body.min_anchor_count === 'number' ? body.min_anchor_count : 2,
        offset_change_threshold_seconds:
          typeof body.offset_change_threshold_seconds === 'number'
            ? body.offset_change_threshold_seconds
            : 15,
        uncertainty_threshold_seconds:
          typeof body.uncertainty_threshold_seconds === 'number'
            ? body.uncertainty_threshold_seconds
            : 10,
        drift_rate_threshold_sec_per_hour:
          typeof body.drift_rate_threshold_sec_per_hour === 'number'
            ? body.drift_rate_threshold_sec_per_hour
            : 2,
        actor: typeof body.actor === 'string' ? body.actor : 'investigator',
      });
      res.status(result.statusCode === 200 ? 201 : result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to run temporal analysis' });
    }
  });

  app.get('/api/temporal-analysis/summary', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.temporal_cli', 'summary', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        run_id: typeof req.query.run_id === 'string' ? req.query.run_id : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load temporal analysis summary' });
    }
  });

  app.get('/api/temporal-analysis/windows', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.temporal_cli', 'windows', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        run_id: typeof req.query.run_id === 'string' ? req.query.run_id : undefined,
        coverage_status: typeof req.query.coverage_status === 'string' ? req.query.coverage_status : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load temporal windows' });
    }
  });

  app.get('/api/temporal-analysis/boundaries', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.temporal_cli', 'boundaries', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        run_id: typeof req.query.run_id === 'string' ? req.query.run_id : undefined,
        boundary_type: typeof req.query.boundary_type === 'string' ? req.query.boundary_type : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load temporal boundaries' });
    }
  });

  app.get('/api/temporal-analysis/anomalies', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.temporal_cli', 'anomalies', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        run_id: typeof req.query.run_id === 'string' ? req.query.run_id : undefined,
        anomaly_type: typeof req.query.anomaly_type === 'string' ? req.query.anomaly_type : undefined,
        severity: typeof req.query.severity === 'string' ? req.query.severity : undefined,
        review_status: typeof req.query.review_status === 'string' ? req.query.review_status : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load temporal anomalies' });
    }
  });

  app.patch('/api/temporal-analysis/anomalies/:id/review', async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const result = await runPythonJsonCli('database.temporal_cli', 'review-anomaly', {
        anomaly_id: req.params.id,
        review_status: typeof body.review_status === 'string' ? body.review_status : '',
        review_notes: typeof body.review_notes === 'string' ? body.review_notes : '',
        actor: typeof body.actor === 'string' ? body.actor : 'investigator',
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to update anomaly review status' });
    }
  });

  app.get('/api/temporal-analysis/clock-model', async (req, res) => {
    try {
      const limitVal =
        typeof req.query.event_limit === 'string' ? Number.parseInt(req.query.event_limit, 10) : 200;
      const includeEstimates = req.query.include_event_estimates !== 'false';
      const result = await runPythonJsonCli('database.temporal_cli', 'clock-model', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        run_id: typeof req.query.run_id === 'string' ? req.query.run_id : undefined,
        include_event_estimates: includeEstimates,
        event_limit: Number.isFinite(limitVal) ? limitVal : 200,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load piecewise clock model' });
    }
  });

  app.get('/api/temporal-analysis/runs', async (req, res) => {
    try {
      const limitVal = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 25;
      const result = await runPythonJsonCli('database.temporal_cli', 'runs', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        limit: Number.isFinite(limitVal) ? limitVal : 25,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load temporal analysis runs' });
    }
  });

  // Phase 7: Advanced NTFS Timestamp Manipulation Detection & Cross-Artifact Correlation API
  app.post('/api/ntfs-analysis/run', async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const result = await runPythonJsonCli('database.ntfs_cli', 'run', {
        investigation_id: typeof body.investigation_id === 'string' ? body.investigation_id : '',
        discrepancy_threshold_seconds:
          typeof body.discrepancy_threshold_seconds === 'number' ? body.discrepancy_threshold_seconds : 300,
        large_discrepancy_threshold_seconds:
          typeof body.large_discrepancy_threshold_seconds === 'number'
            ? body.large_discrepancy_threshold_seconds
            : 86400,
        tunneling_window_seconds:
          typeof body.tunneling_window_seconds === 'number' ? body.tunneling_window_seconds : 15,
        repeated_metadata_threshold:
          typeof body.repeated_metadata_threshold === 'number' ? body.repeated_metadata_threshold : 3,
        correlation_tolerance_seconds:
          typeof body.correlation_tolerance_seconds === 'number' ? body.correlation_tolerance_seconds : 300,
        actor: typeof body.actor === 'string' ? body.actor : 'investigator',
      });
      res.status(result.statusCode === 200 ? 201 : result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to run NTFS analysis' });
    }
  });

  app.get('/api/ntfs-analysis/summary', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.ntfs_cli', 'summary', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        run_id: typeof req.query.run_id === 'string' ? req.query.run_id : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load NTFS analysis summary' });
    }
  });

  app.get('/api/ntfs-analysis/findings', async (req, res) => {
    try {
      const limitVal = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 200;
      const result = await runPythonJsonCli('database.ntfs_cli', 'findings', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        run_id: typeof req.query.run_id === 'string' ? req.query.run_id : undefined,
        rule_id: typeof req.query.rule_id === 'string' ? req.query.rule_id : undefined,
        classification: typeof req.query.classification === 'string' ? req.query.classification : undefined,
        severity: typeof req.query.severity === 'string' ? req.query.severity : undefined,
        review_status: typeof req.query.review_status === 'string' ? req.query.review_status : undefined,
        search: typeof req.query.search === 'string' ? req.query.search : undefined,
        limit: Number.isFinite(limitVal) ? limitVal : 200,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load NTFS findings' });
    }
  });

  app.get('/api/ntfs-analysis/findings/:id', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.ntfs_cli', 'finding-detail', {
        finding_id: req.params.id,
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load NTFS finding detail' });
    }
  });

  app.get('/api/ntfs-analysis/runs', async (req, res) => {
    try {
      const limitVal = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 25;
      const result = await runPythonJsonCli('database.ntfs_cli', 'runs', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        limit: Number.isFinite(limitVal) ? limitVal : 25,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load NTFS analysis runs' });
    }
  });

  app.get('/api/ntfs-analysis/correlations', async (req, res) => {
    try {
      const limitVal = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 200;
      const result = await runPythonJsonCli('database.ntfs_cli', 'correlations', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        run_id: typeof req.query.run_id === 'string' ? req.query.run_id : undefined,
        correlation_method:
          typeof req.query.correlation_method === 'string' ? req.query.correlation_method : undefined,
        artifact_type: typeof req.query.artifact_type === 'string' ? req.query.artifact_type : undefined,
        limit: Number.isFinite(limitVal) ? limitVal : 200,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load NTFS correlations' });
    }
  });

  app.patch('/api/ntfs-analysis/findings/:id/review', async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const result = await runPythonJsonCli('database.ntfs_cli', 'review-finding', {
        finding_id: req.params.id,
        review_status: typeof body.review_status === 'string' ? body.review_status : '',
        reason: typeof body.reason === 'string' ? body.reason : '',
        reviewer: typeof body.reviewer === 'string' ? body.reviewer : 'investigator',
        investigation_id: typeof body.investigation_id === 'string' ? body.investigation_id : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to update NTFS finding review' });
    }
  });

  // Phase 8 — Isolation Forest-Based Temporal Anomaly Detection APIs
  app.post('/api/ml-analysis/train', async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const result = await runPythonJsonCli('database.ml_cli', 'train', {
        investigation_id: typeof body.investigation_id === 'string' ? body.investigation_id : '',
        contamination: typeof body.contamination === 'number' ? body.contamination : 0.05,
        n_estimators: typeof body.n_estimators === 'number' ? body.n_estimators : 100,
        random_state: typeof body.random_state === 'number' ? body.random_state : 42,
        max_samples:
          typeof body.max_samples === 'number' || typeof body.max_samples === 'string'
            ? body.max_samples
            : 'auto',
        selected_features: Array.isArray(body.selected_features) ? body.selected_features : undefined,
        confirm_training: body.confirm_training === true,
        actor: typeof body.actor === 'string' ? body.actor : 'investigator',
      });
      res.status(result.statusCode === 200 ? 201 : result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to train ML anomaly model' });
    }
  });

  app.post('/api/ml-analysis/predict', async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const result = await runPythonJsonCli('database.ml_cli', 'predict', {
        investigation_id: typeof body.investigation_id === 'string' ? body.investigation_id : '',
        model_id: typeof body.model_id === 'string' && body.model_id.trim() ? body.model_id.trim() : undefined,
        high_anomaly_threshold:
          typeof body.high_anomaly_threshold === 'number' ? body.high_anomaly_threshold : 0.62,
        unusual_threshold: typeof body.unusual_threshold === 'number' ? body.unusual_threshold : 0.54,
        min_feature_coverage:
          typeof body.min_feature_coverage === 'number' ? body.min_feature_coverage : 0.35,
        use_model_offset: typeof body.use_model_offset === 'boolean' ? body.use_model_offset : true,
        actor: typeof body.actor === 'string' ? body.actor : 'investigator',
      });
      res.status(result.statusCode === 200 ? 201 : result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to execute ML anomaly prediction' });
    }
  });

  app.get('/api/ml-analysis/summary', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.ml_cli', 'summary', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        run_id: typeof req.query.run_id === 'string' ? req.query.run_id : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load ML analysis summary' });
    }
  });

  app.get('/api/ml-analysis/predictions', async (req, res) => {
    try {
      const limitVal = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 200;
      const result = await runPythonJsonCli('database.ml_cli', 'predictions', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        run_id: typeof req.query.run_id === 'string' ? req.query.run_id : undefined,
        classification: typeof req.query.classification === 'string' ? req.query.classification : undefined,
        review_status: typeof req.query.review_status === 'string' ? req.query.review_status : undefined,
        search: typeof req.query.search === 'string' ? req.query.search : undefined,
        limit: Number.isFinite(limitVal) ? limitVal : 200,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load ML predictions' });
    }
  });

  app.get('/api/ml-analysis/predictions/:id', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.ml_cli', 'prediction-detail', {
        prediction_id: req.params.id,
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load ML prediction detail' });
    }
  });

  app.patch('/api/ml-analysis/predictions/:id/review', async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const result = await runPythonJsonCli('database.ml_cli', 'review-prediction', {
        prediction_id: req.params.id,
        review_status: typeof body.review_status === 'string' ? body.review_status : '',
        reason: typeof body.reason === 'string' ? body.reason : '',
        reviewer: typeof body.reviewer === 'string' ? body.reviewer : 'investigator',
        investigation_id: typeof body.investigation_id === 'string' ? body.investigation_id : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to update ML prediction review' });
    }
  });

  app.get('/api/ml-analysis/models', async (req, res) => {
    try {
      const limitVal = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 50;
      const includeAll = req.query.include_all_compatible === 'true' || req.query.include_all_compatible === '1';
      const result = await runPythonJsonCli('database.ml_cli', 'models', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        include_all_compatible: includeAll,
        limit: Number.isFinite(limitVal) ? limitVal : 50,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load ML models' });
    }
  });

  app.get('/api/ml-analysis/runs', async (req, res) => {
    try {
      const limitVal = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 25;
      const result = await runPythonJsonCli('database.ml_cli', 'runs', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        run_type: typeof req.query.run_type === 'string' ? req.query.run_type : undefined,
        limit: Number.isFinite(limitVal) ? limitVal : 25,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load ML runs' });
    }
  });

  app.get('/api/ml-analysis/features', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.ml_cli', 'features', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        run_id: typeof req.query.run_id === 'string' ? req.query.run_id : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load ML feature overview' });
    }
  });

  app.get('/api/ml-analysis/correlations', async (req, res) => {
    try {
      const limitVal = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 200;
      const result = await runPythonJsonCli('database.ml_cli', 'correlations', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        run_id: typeof req.query.run_id === 'string' ? req.query.run_id : undefined,
        correlation_type:
          typeof req.query.correlation_type === 'string' ? req.query.correlation_type : undefined,
        limit: Number.isFinite(limitVal) ? limitVal : 200,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load ML correlations' });
    }
  });

  // Phase 9 — Unified Interactive Digital Forensic Timeline & Event Reconstruction APIs
  const parseTimelineQueryFilters = (query: Record<string, unknown>) => ({
    investigation_id: typeof query.investigation_id === 'string' ? query.investigation_id : '',
    mode: typeof query.mode === 'string' ? query.mode : 'observed',
    date_from: typeof query.date_from === 'string' ? query.date_from : undefined,
    date_to: typeof query.date_to === 'string' ? query.date_to : undefined,
    time_from: typeof query.time_from === 'string' ? query.time_from : undefined,
    time_to: typeof query.time_to === 'string' ? query.time_to : undefined,
    event_category: typeof query.event_category === 'string' ? query.event_category : undefined,
    source_artifact: typeof query.source_artifact === 'string' ? query.source_artifact : undefined,
    evidence_id: typeof query.evidence_id === 'string' ? query.evidence_id : undefined,
    event_type: typeof query.event_type === 'string' ? query.event_type : undefined,
    file_path: typeof query.file_path === 'string' ? query.file_path : undefined,
    file_name: typeof query.file_name === 'string' ? query.file_name : undefined,
    anomaly_classification:
      typeof query.anomaly_classification === 'string' ? query.anomaly_classification : undefined,
    severity: typeof query.severity === 'string' ? query.severity : undefined,
    boundary_id: typeof query.boundary_id === 'string' ? query.boundary_id : undefined,
    ntfs_rule_id: typeof query.ntfs_rule_id === 'string' ? query.ntfs_rule_id : undefined,
    ml_classification: typeof query.ml_classification === 'string' ? query.ml_classification : undefined,
    review_status: typeof query.review_status === 'string' ? query.review_status : undefined,
    search: typeof query.search === 'string' ? query.search : undefined,
    sort_by: typeof query.sort_by === 'string' ? query.sort_by : undefined,
    sort_dir: typeof query.sort_dir === 'string' ? query.sort_dir : 'asc',
  });

  app.get('/api/timeline/summary', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.timeline_cli', 'summary', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : '',
        force_refresh: req.query.force_refresh === 'true' || req.query.force_refresh === '1',
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load timeline summary' });
    }
  });

  app.get('/api/timeline/events', async (req, res) => {
    try {
      const pageVal = typeof req.query.page === 'string' ? Number.parseInt(req.query.page, 10) : 1;
      const pageSizeVal = typeof req.query.page_size === 'string' ? Number.parseInt(req.query.page_size, 10) : 50;
      const result = await runPythonJsonCli('database.timeline_cli', 'events', {
        ...parseTimelineQueryFilters(req.query as Record<string, unknown>),
        page: Number.isFinite(pageVal) ? pageVal : 1,
        page_size: Number.isFinite(pageSizeVal) ? pageSizeVal : 50,
        force_refresh: req.query.force_refresh === 'true' || req.query.force_refresh === '1',
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to query timeline events' });
    }
  });

  app.get('/api/timeline/events/:id', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.timeline_cli', 'event-detail', {
        timeline_event_id: req.params.id,
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load timeline event detail' });
    }
  });

  app.get('/api/timeline/related/:id', async (req, res) => {
    try {
      const limitVal = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 50;
      const result = await runPythonJsonCli('database.timeline_cli', 'related', {
        timeline_event_id: req.params.id,
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        limit: Number.isFinite(limitVal) ? limitVal : 50,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load related timeline events' });
    }
  });

  app.get('/api/timeline/boundaries', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.timeline_cli', 'boundaries', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : '',
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load timeline boundaries' });
    }
  });

  app.get('/api/timeline/sources', async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.timeline_cli', 'sources', {
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : '',
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load timeline sources' });
    }
  });

  app.get('/api/timeline/export', async (req, res) => {
    try {
      const maxRowsVal = typeof req.query.max_rows === 'string' ? Number.parseInt(req.query.max_rows, 10) : 10000;
      const result = await runPythonJsonCli('database.timeline_cli', 'export', {
        ...parseTimelineQueryFilters(req.query as Record<string, unknown>),
        actor: typeof req.query.actor === 'string' ? req.query.actor : 'investigator',
        max_rows: Number.isFinite(maxRowsVal) ? maxRowsVal : 10000,
      });
      if (result.statusCode !== 200) {
        res.status(result.statusCode).json(result.body);
        return;
      }
      const filename = String(result.body.filename || 'eta_timeline.csv').replace(/["\r\n\\\/]/g, '_');
      const csvContent = String(result.body.csv_content || '');
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-Timeline-Row-Count', String(result.body.row_count ?? 0));
      res.status(200).send(csvContent);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to export timeline CSV' });
    }
  });

  // Phase 10 — RAG-Based Digital Forensic Knowledge Assistant APIs
  const knowledgeReadLimiter = createRateLimiter(120, 60_000);
  const knowledgeWriteLimiter = createRateLimiter(45, 60_000);

  app.get('/api/knowledge/categories', knowledgeReadLimiter, async (_req, res) => {
    try {
      const result = await runPythonJsonCli('database.knowledge_cli', 'list-categories');
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to list knowledge categories' });
    }
  });

  app.post('/api/knowledge/categories', knowledgeWriteLimiter, async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const result = await runPythonJsonCli('database.knowledge_cli', 'create-category', body);
      res.status(result.statusCode === 200 ? 201 : result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to create knowledge category' });
    }
  });

  app.post(
    '/api/knowledge/documents/upload',
    knowledgeWriteLimiter,
    express.raw({ type: 'application/octet-stream', limit: '25mb' }),
    express.json({ limit: '25mb' }),
    async (req, res) => {
      let stagedPath = '';
      try {
        if (Buffer.isBuffer(req.body)) {
          fs.mkdirSync(STAGING_DIR, { recursive: true });
          stagedPath = path.resolve(STAGING_DIR, `${crypto.randomUUID()}.kdoc.stage`);
          if (!stagedPath.startsWith(STAGING_DIR + path.sep)) {
            res.status(400).json({ error: 'Invalid staging path', code: 'PATH_TRAVERSAL' });
            return;
          }
          fs.writeFileSync(stagedPath, req.body);

          const result = await runPythonJsonCli('database.knowledge_cli', 'upload', {
            staged_path: stagedPath,
            original_filename: safeDecodeHeader(req.headers['x-original-filename']),
            title: safeDecodeHeader(req.headers['x-doc-title']) || undefined,
            category_slug: safeDecodeHeader(req.headers['x-category-slug']) || 'digital_forensics_fundamentals',
            document_type: safeDecodeHeader(req.headers['x-document-type']) || 'uploaded_reference',
            author: safeDecodeHeader(req.headers['x-author']) || undefined,
            publisher: safeDecodeHeader(req.headers['x-publisher']) || undefined,
            publication_date: safeDecodeHeader(req.headers['x-publication-date']) || undefined,
            source_url: safeDecodeHeader(req.headers['x-source-url']) || undefined,
            document_version: safeDecodeHeader(req.headers['x-document-version']) || undefined,
            verification_status: safeDecodeHeader(req.headers['x-verification-status']) || 'unverified',
            access_scope: safeDecodeHeader(req.headers['x-access-scope']) || 'public_knowledge',
            investigation_id: safeDecodeHeader(req.headers['x-investigation-id']) || undefined,
            uploaded_by: safeDecodeHeader(req.headers['x-actor']) || 'Lead Investigator',
            notes: safeDecodeHeader(req.headers['x-notes']) || undefined,
            auto_index: safeDecodeHeader(req.headers['x-auto-index']).toLowerCase() !== 'false',
          });
          res.status(result.statusCode === 200 ? 201 : result.statusCode).json(result.body);
          return;
        }

        const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
        const result = await runPythonJsonCli('database.knowledge_cli', 'upload', body);
        res.status(result.statusCode === 200 ? 201 : result.statusCode).json(result.body);
      } catch (error) {
        res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to upload knowledge document' });
      } finally {
        if (stagedPath && fs.existsSync(stagedPath)) {
          try {
            fs.unlinkSync(stagedPath);
          } catch {
            // Best-effort cleanup
          }
        }
      }
    }
  );

  app.get('/api/knowledge/documents', knowledgeReadLimiter, async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.knowledge_cli', 'list-documents', {
        category_slug: typeof req.query.category_slug === 'string' ? req.query.category_slug : undefined,
        document_type: typeof req.query.document_type === 'string' ? req.query.document_type : undefined,
        verification_status:
          typeof req.query.verification_status === 'string' ? req.query.verification_status : undefined,
        index_status: typeof req.query.index_status === 'string' ? req.query.index_status : undefined,
        access_scope: typeof req.query.access_scope === 'string' ? req.query.access_scope : undefined,
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        search: typeof req.query.search === 'string' ? req.query.search : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to list knowledge documents' });
    }
  });

  app.get('/api/knowledge/documents/:id', knowledgeReadLimiter, async (req, res) => {
    try {
      const includeChunks = req.query.include_chunks !== 'false';
      const result = await runPythonJsonCli('database.knowledge_cli', 'get-document', {
        document_id: req.params.id,
        include_chunks: includeChunks,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load knowledge document' });
    }
  });

  app.patch('/api/knowledge/documents/:id', knowledgeWriteLimiter, async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const result = await runPythonJsonCli('database.knowledge_cli', 'update-document', {
        ...body,
        document_id: req.params.id,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to update knowledge document' });
    }
  });

  app.post('/api/knowledge/documents/:id/verify', knowledgeReadLimiter, async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.knowledge_cli', 'verify-document', {
        document_id: req.params.id,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to verify knowledge document' });
    }
  });

  app.delete('/api/knowledge/documents/:id', knowledgeWriteLimiter, async (req, res) => {
    try {
      const actor = typeof req.query.actor === 'string' ? req.query.actor : 'Lead Investigator';
      const result = await runPythonJsonCli('database.knowledge_cli', 'delete-document', {
        document_id: req.params.id,
        actor,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to delete knowledge document' });
    }
  });

  app.post('/api/knowledge/index', knowledgeWriteLimiter, async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const result = await runPythonJsonCli('database.knowledge_cli', 'index', {
        document_ids: Array.isArray(body.document_ids) ? body.document_ids : undefined,
        rebuild: Boolean(body.rebuild),
        chunk_size: typeof body.chunk_size === 'number' ? body.chunk_size : undefined,
        chunk_overlap: typeof body.chunk_overlap === 'number' ? body.chunk_overlap : undefined,
        actor: typeof body.actor === 'string' ? body.actor : 'Lead Investigator',
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to run knowledge indexing' });
    }
  });

  app.get('/api/knowledge/index/status', knowledgeReadLimiter, async (_req, res) => {
    try {
      const result = await runPythonJsonCli('database.knowledge_cli', 'index-status');
      if (result.statusCode === 200) {
        res.status(200).json({
          ...result.body,
          external_ai_configured: Boolean((process.env.GEMINI_API_KEY || '').trim()),
          external_ai_model: (process.env.ETA_GEMINI_MODEL || 'gemini-helium').trim() || 'gemini-helium',
        });
        return;
      }
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load knowledge index status' });
    }
  });

  app.post('/api/knowledge/chat', knowledgeWriteLimiter, async (req, res) => {
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const wantsStream = Boolean(body.stream);
    try {
      // Phase A: Scope-isolated retrieval, privacy policy check, and prompt assembly
      const prepared = await runPythonJsonCli('database.knowledge_cli', 'prepare-chat', {
        query: typeof body.query === 'string' ? body.query : '',
        mode: typeof body.mode === 'string' ? body.mode : 'general',
        investigation_id: typeof body.investigation_id === 'string' ? body.investigation_id : undefined,
        conversation_id: typeof body.conversation_id === 'string' ? body.conversation_id : undefined,
        top_k: typeof body.top_k === 'number' ? body.top_k : 5,
        similarity_threshold:
          typeof body.similarity_threshold === 'number' ? body.similarity_threshold : undefined,
        category_slug: typeof body.category_slug === 'string' && body.category_slug ? body.category_slug : undefined,
        document_type: typeof body.document_type === 'string' && body.document_type ? body.document_type : undefined,
        verification_status:
          typeof body.verification_status === 'string' && body.verification_status
            ? body.verification_status
            : undefined,
        document_id: typeof body.document_id === 'string' && body.document_id ? body.document_id : undefined,
        include_private_docs: Boolean(body.include_private_docs),
        allow_external_ai: Boolean(body.allow_external_ai),
        authorize_external_ai_for_case: Boolean(body.authorize_external_ai_for_case),
        actor: typeof body.actor === 'string' ? body.actor : 'Lead Investigator',
      });

      if (prepared.statusCode !== 200) {
        res.status(prepared.statusCode).json(prepared.body);
        return;
      }

      const turnId = String(prepared.body.turn_id || '');
      const canCallExternal = Boolean(prepared.body.can_call_external_ai);
      const insufficient = Boolean(prepared.body.insufficient_context);

      // Phase B: Optional server-side Gemini grounded synthesis (ONLY when explicitly authorized)
      let externalModelText: string | undefined;
      let externalModelName: string | undefined;
      let externalError: string | undefined;

      if (canCallExternal && !insufficient) {
        const sysPrompt = String(prepared.body.system_prompt || '');
        const usrPrompt = String(prepared.body.user_prompt || '');
        if (getServerGeminiClient()) {
          try {
            const gen = await generateGroundedGeminiAnswer(sysPrompt, usrPrompt);
            externalModelText = gen.text;
            externalModelName = gen.model;
          } catch (err) {
            externalError =
              err instanceof Error
                ? `Gemini synthesis unavailable (${err.message}); fell back to local retrieval-only mode.`
                : 'Gemini synthesis unavailable; fell back to local retrieval-only mode.';
          }
        } else {
          externalError =
            'GEMINI_API_KEY is not configured in the server environment; fell back to local retrieval-only mode.';
        }
      }

      // Phase C: Citation validation, audit logging, and SQLite persistence
      const finalized = await runPythonJsonCli('database.knowledge_cli', 'finalize-chat', {
        turn_id: turnId,
        external_model_text: externalModelText,
        external_model_name: externalModelName,
        external_error: externalError,
      });

      if (wantsStream && finalized.statusCode === 200) {
        res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
        res.setHeader('Cache-Control', 'no-cache');
        res.setHeader('Connection', 'keep-alive');
        res.write(`event: retrieval\ndata: ${JSON.stringify(finalized.body.retrieval)}\n\n`);
        res.write(`event: complete\ndata: ${JSON.stringify(finalized.body)}\n\n`);
        res.end();
        return;
      }

      res.status(finalized.statusCode).json(finalized.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to execute RAG knowledge query' });
    }
  });

  app.get('/api/knowledge/conversations', knowledgeReadLimiter, async (req, res) => {
    try {
      const limitVal = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 50;
      const result = await runPythonJsonCli('database.knowledge_cli', 'list-conversations', {
        mode: typeof req.query.mode === 'string' ? req.query.mode : undefined,
        investigation_id: typeof req.query.investigation_id === 'string' ? req.query.investigation_id : undefined,
        limit: Number.isFinite(limitVal) ? limitVal : 50,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to list knowledge conversations' });
    }
  });

  app.get('/api/knowledge/conversations/:id', knowledgeReadLimiter, async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.knowledge_cli', 'get-conversation', {
        conversation_id: req.params.id,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load knowledge conversation' });
    }
  });

  app.delete('/api/knowledge/conversations/:id', knowledgeWriteLimiter, async (req, res) => {
    try {
      const actor = typeof req.query.actor === 'string' ? req.query.actor : 'Lead Investigator';
      const result = await runPythonJsonCli('database.knowledge_cli', 'delete-conversation', {
        conversation_id: req.params.id,
        actor,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to delete knowledge conversation' });
    }
  });

  app.get('/api/knowledge/sources/:id', knowledgeReadLimiter, async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.knowledge_cli', 'get-source', {
        source_id: req.params.id,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load knowledge source' });
    }
  });

  // =========================================================================
  // Phase 11 — Explainable AI-Assisted Digital Forensic Investigation APIs
  // =========================================================================
  const investigationAiReadLimiter = createRateLimiter(120, 60_000);
  const investigationAiWriteLimiter = createRateLimiter(45, 60_000);

  app.get('/api/investigation-ai/dashboard/:investigationId', investigationAiReadLimiter, async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.investigation_ai_cli', 'dashboard', {
        investigation_id: req.params.investigationId,
      });
      if (result.statusCode === 200) {
        res.status(200).json({
          ...result.body,
          external_ai_configured: Boolean((process.env.GEMINI_API_KEY || '').trim()),
          external_ai_model: (process.env.ETA_GEMINI_MODEL || 'gemini-helium').trim() || 'gemini-helium',
        });
        return;
      }
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to load Investigation AI dashboard',
      });
    }
  });

  app.get('/api/investigation-ai/summary/:investigationId', investigationAiReadLimiter, async (req, res) => {
    try {
      const persist = req.query.persist !== 'false';
      const actor = typeof req.query.actor === 'string' && req.query.actor.trim()
        ? req.query.actor.trim()
        : 'Lead Investigator';
      const result = await runPythonJsonCli('database.investigation_ai_cli', 'summary', {
        investigation_id: req.params.investigationId,
        persist,
        actor,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to generate investigation summary',
      });
    }
  });

  app.get('/api/investigation-ai/recommendations/:investigationId', investigationAiReadLimiter, async (req, res) => {
    try {
      const persist = req.query.persist !== 'false';
      const actor = typeof req.query.actor === 'string' && req.query.actor.trim()
        ? req.query.actor.trim()
        : 'Lead Investigator';
      const result = await runPythonJsonCli('database.investigation_ai_cli', 'recommendations', {
        investigation_id: req.params.investigationId,
        persist,
        actor,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to analyze investigation evidence gaps',
      });
    }
  });

  app.post('/api/investigation-ai/chat', investigationAiWriteLimiter, async (req, res) => {
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    try {
      // Phase A: Strict investigation isolation, read-only context build, deterministic reasoning
      const prepared = await runPythonJsonCli('database.investigation_ai_cli', 'prepare-chat', {
        investigation_id: typeof body.investigation_id === 'string' ? body.investigation_id : '',
        query: typeof body.query === 'string' ? body.query : '',
        session_id: typeof body.session_id === 'string' && body.session_id.trim() ? body.session_id.trim() : undefined,
        include_rag: body.include_rag !== false,
        include_private_docs: body.include_private_docs !== false,
        rag_top_k: typeof body.rag_top_k === 'number' ? body.rag_top_k : 5,
        allow_external_ai: Boolean(body.allow_external_ai),
        authorize_external_ai_for_case: Boolean(body.authorize_external_ai_for_case),
        actor: typeof body.actor === 'string' && body.actor.trim() ? body.actor.trim() : 'Lead Investigator',
      });

      if (prepared.statusCode !== 200) {
        res.status(prepared.statusCode).json(prepared.body);
        return;
      }

      const turnId = String(prepared.body.turn_id || '');
      const canCallExternal = Boolean(prepared.body.can_call_external_ai);
      const insufficient = Boolean(prepared.body.insufficient_evidence);

      // Phase B: Optional server-side Gemini synthesis ONLY when dual-consent authorized
      let externalModelText: string | undefined;
      let externalModelName: string | undefined;
      let externalError: string | undefined;

      if (canCallExternal && !insufficient) {
        const sysPrompt = String(prepared.body.system_prompt || '');
        const usrPrompt = String(prepared.body.user_prompt || '');
        if (getServerGeminiClient()) {
          try {
            const gen = await generateGroundedGeminiAnswer(sysPrompt, usrPrompt);
            externalModelText = gen.text;
            externalModelName = gen.model;
          } catch (err) {
            externalError =
              err instanceof Error
                ? `Gemini synthesis unavailable (${err.message}); fell back to local grounded explanation.`
                : 'Gemini synthesis unavailable; fell back to local grounded explanation.';
          }
        } else {
          externalError =
            'GEMINI_API_KEY is not configured in the server environment; fell back to local grounded explanation.';
        }
      }

      // Phase C: Anti-hallucination citation/record-ID verification & SQLite persistence
      const finalized = await runPythonJsonCli('database.investigation_ai_cli', 'finalize-chat', {
        turn_id: turnId,
        external_model_text: externalModelText,
        external_model_name: externalModelName,
        external_error: externalError,
      });

      res.status(finalized.statusCode).json(finalized.body);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to execute Investigation AI query',
      });
    }
  });

  app.get('/api/investigation-ai/sessions', investigationAiReadLimiter, async (req, res) => {
    try {
      const limitVal = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 50;
      const result = await runPythonJsonCli('database.investigation_ai_cli', 'list-sessions', {
        investigation_id:
          typeof req.query.investigation_id === 'string' && req.query.investigation_id.trim()
            ? req.query.investigation_id.trim()
            : undefined,
        limit: Number.isFinite(limitVal) ? limitVal : 50,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to list Investigation AI sessions',
      });
    }
  });

  app.get('/api/investigation-ai/sessions/:id', investigationAiReadLimiter, async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.investigation_ai_cli', 'get-session', {
        session_id: req.params.id,
        investigation_id:
          typeof req.query.investigation_id === 'string' && req.query.investigation_id.trim()
            ? req.query.investigation_id.trim()
            : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to load Investigation AI session',
      });
    }
  });

  app.delete('/api/investigation-ai/sessions/:id', investigationAiWriteLimiter, async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.investigation_ai_cli', 'clear-session', {
        session_id: req.params.id,
        investigation_id:
          typeof req.query.investigation_id === 'string' && req.query.investigation_id.trim()
            ? req.query.investigation_id.trim()
            : undefined,
        actor:
          typeof req.query.actor === 'string' && req.query.actor.trim()
            ? req.query.actor.trim()
            : 'Lead Investigator',
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to delete Investigation AI session',
      });
    }
  });

  app.get('/api/investigation-ai/explanations/:id', investigationAiReadLimiter, async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.investigation_ai_cli', 'get-explanation', {
        explanation_id: req.params.id,
        investigation_id:
          typeof req.query.investigation_id === 'string' && req.query.investigation_id.trim()
            ? req.query.investigation_id.trim()
            : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to load AI investigation explanation',
      });
    }
  });

  app.post('/api/investigation-ai/explanations/:id/review', investigationAiWriteLimiter, async (req, res) => {
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    try {
      const result = await runPythonJsonCli('database.investigation_ai_cli', 'review-explanation', {
        explanation_id: req.params.id,
        investigation_id:
          typeof body.investigation_id === 'string' && body.investigation_id.trim()
            ? body.investigation_id.trim()
            : undefined,
        review_status: typeof body.review_status === 'string' ? body.review_status : '',
        reviewer_name:
          typeof body.reviewer_name === 'string' && body.reviewer_name.trim()
            ? body.reviewer_name.trim()
            : 'Lead Investigator',
        reviewer_notes: typeof body.reviewer_notes === 'string' ? body.reviewer_notes : '',
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to record explanation review',
      });
    }
  });

  // Phase 12: Automated Forensic Report Generation API
  const reportWriteLimiter = createRateLimiter(30, 60_000);
  const reportReadLimiter = createRateLimiter(120, 60_000);

  app.post('/api/forensic-reports/validate/:investigationId', reportWriteLimiter, async (req, res) => {
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    try {
      const result = await runPythonJsonCli('database.report_cli', 'validate', {
        investigation_id: req.params.investigationId,
        selected_sections: Array.isArray(body.selected_sections) ? body.selected_sections : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to validate forensic report data',
      });
    }
  });

  app.post('/api/forensic-reports/preview/:investigationId', reportWriteLimiter, async (req, res) => {
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    try {
      const result = await runPythonJsonCli('database.report_cli', 'preview', {
        investigation_id: req.params.investigationId,
        report_title: typeof body.report_title === 'string' ? body.report_title : undefined,
        selected_sections: Array.isArray(body.selected_sections) ? body.selected_sections : undefined,
        generated_by: typeof body.generated_by === 'string' && body.generated_by.trim() ? body.generated_by.trim() : 'Lead Investigator',
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to preview forensic report',
      });
    }
  });

  app.post('/api/forensic-reports/generate/:investigationId', reportWriteLimiter, async (req, res) => {
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    try {
      const result = await runPythonJsonCli('database.report_cli', 'generate', {
        investigation_id: req.params.investigationId,
        report_title: typeof body.report_title === 'string' ? body.report_title : undefined,
        selected_sections: Array.isArray(body.selected_sections) ? body.selected_sections : undefined,
        export_formats: Array.isArray(body.export_formats) ? body.export_formats : undefined,
        csv_sections: Array.isArray(body.csv_sections) ? body.csv_sections : undefined,
        generated_by: typeof body.generated_by === 'string' && body.generated_by.trim() ? body.generated_by.trim() : 'Lead Investigator',
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to generate forensic report',
      });
    }
  });

  app.get('/api/forensic-reports/details/:reportId', reportReadLimiter, async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.report_cli', 'details', {
        report_id: req.params.reportId,
        investigation_id:
          typeof req.query.investigation_id === 'string' && req.query.investigation_id.trim()
            ? req.query.investigation_id.trim()
            : undefined,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to load forensic report details',
      });
    }
  });

  async function handleReportDownload(
    req: express.Request,
    res: express.Response,
    exportFormat: 'pdf' | 'html' | 'csv',
    csvSection = ''
  ): Promise<void> {
    try {
      const result = await runPythonJsonCli('database.report_cli', 'download-info', {
        report_id: req.params.reportId,
        export_format: exportFormat,
        csv_section: csvSection,
        investigation_id:
          typeof req.query.investigation_id === 'string' && req.query.investigation_id.trim()
            ? req.query.investigation_id.trim()
            : undefined,
      });
      if (result.statusCode !== 200) {
        res.status(result.statusCode).json(result.body);
        return;
      }
      const rawTargetPath = String(result.body.resolved_path || '');
      const filename = String(result.body.safe_filename || `report.${exportFormat}`).replace(/["\r\n\\\/]/g, '_');
      const mimeType = String(result.body.mime_type || 'application/octet-stream');

      if (!rawTargetPath || !fs.existsSync(rawTargetPath) || !fs.existsSync(REPORTS_ROOT)) {
        res.status(403).json({ error: 'Report file outside confined storage or unavailable.' });
        return;
      }
      const realReportsRoot = fs.realpathSync.native ? fs.realpathSync.native(REPORTS_ROOT) : fs.realpathSync(REPORTS_ROOT);
      const targetPath = fs.realpathSync.native ? fs.realpathSync.native(rawTargetPath) : fs.realpathSync(rawTargetPath);
      const normalizedRoot = process.platform === 'win32' ? realReportsRoot.toLowerCase() : realReportsRoot;
      const normalizedTarget = process.platform === 'win32' ? targetPath.toLowerCase() : targetPath;
      if (!normalizedTarget.startsWith(normalizedRoot + path.sep)) {
        res.status(403).json({ error: 'Report file outside confined storage or unavailable.' });
        return;
      }
      res.setHeader('Content-Type', mimeType);
      res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-Report-SHA256', String(result.body.sha256_hash || ''));
      fs.createReadStream(targetPath).pipe(res);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to download forensic report',
      });
    }
  }

  app.get('/api/forensic-reports/download/:reportId/pdf', reportReadLimiter, async (req, res) => {
    await handleReportDownload(req, res, 'pdf');
  });

  app.get('/api/forensic-reports/download/:reportId/html', reportReadLimiter, async (req, res) => {
    await handleReportDownload(req, res, 'html');
  });

  app.get('/api/forensic-reports/download/:reportId/csv/:section', reportReadLimiter, async (req, res) => {
    await handleReportDownload(req, res, 'csv', req.params.section);
  });

  app.get('/api/forensic-reports/verify/:reportId', reportReadLimiter, async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.report_cli', 'verify', {
        report_id: req.params.reportId,
        investigation_id:
          typeof req.query.investigation_id === 'string' && req.query.investigation_id.trim()
            ? req.query.investigation_id.trim()
            : undefined,
        verified_by:
          typeof req.query.verified_by === 'string' && req.query.verified_by.trim()
            ? req.query.verified_by.trim()
            : 'Lead Investigator',
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to verify report integrity',
      });
    }
  });

  app.post('/api/forensic-reports/review/:reportId', reportWriteLimiter, async (req, res) => {
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    try {
      const result = await runPythonJsonCli('database.report_cli', 'review', {
        report_id: req.params.reportId,
        investigation_id:
          typeof body.investigation_id === 'string' && body.investigation_id.trim()
            ? body.investigation_id.trim()
            : undefined,
        review_status: typeof body.review_status === 'string' ? body.review_status : '',
        reviewer_name:
          typeof body.reviewer_name === 'string' && body.reviewer_name.trim()
            ? body.reviewer_name.trim()
            : 'Lead Investigator',
        rationale: typeof body.rationale === 'string' ? body.rationale : '',
        accepted_findings: Array.isArray(body.accepted_findings) ? body.accepted_findings : [],
        rejected_findings: Array.isArray(body.rejected_findings) ? body.rejected_findings : [],
        inconclusive_findings: Array.isArray(body.inconclusive_findings) ? body.inconclusive_findings : [],
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to record forensic report review',
      });
    }
  });

  app.get('/api/forensic-reports/:investigationId', reportReadLimiter, async (req, res) => {
    try {
      const result = await runPythonJsonCli('database.report_cli', 'list', {
        investigation_id: req.params.investigationId,
      });
      res.status(result.statusCode).json(result.body);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to list forensic reports',
      });
    }
  });

  // Phase 13/14: Read-only Experimental Validation & Research Benchmark API
  app.get('/api/experimental-validation/results', reportReadLimiter, (_req, res) => {
    try {
      if (!fs.existsSync(SYNTHETIC_RESULTS_PATH)) {
        res.status(404).json({ error: 'Experimental validation results not found.' });
        return;
      }
      const raw = fs.readFileSync(SYNTHETIC_RESULTS_PATH, 'utf-8');
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.status(200).send(raw);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to load experimental validation results',
      });
    }
  });

  app.get('/api/experimental-validation/figures/:filename', reportReadLimiter, (req, res) => {
    try {
      const cleanName = path.basename(String(req.params.filename || ''));
      if (!cleanName || !cleanName.endsWith('.png') || cleanName.includes('..')) {
        res.status(400).json({ error: 'Invalid figure filename.' });
        return;
      }
      const candidate = path.resolve(FIGURES_ROOT, cleanName);
      if (!fs.existsSync(FIGURES_ROOT) || !fs.existsSync(candidate)) {
        res.status(404).json({ error: 'Figure not found.' });
        return;
      }
      const realRoot = fs.realpathSync.native ? fs.realpathSync.native(FIGURES_ROOT) : fs.realpathSync(FIGURES_ROOT);
      const realFile = fs.realpathSync.native ? fs.realpathSync.native(candidate) : fs.realpathSync(candidate);
      const normRoot = process.platform === 'win32' ? realRoot.toLowerCase() : realRoot;
      const normFile = process.platform === 'win32' ? realFile.toLowerCase() : realFile;
      if (!normFile.startsWith(normRoot + path.sep)) {
        res.status(403).json({ error: 'Figure path outside confined directory.' });
        return;
      }
      res.setHeader('Content-Type', 'image/png');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      fs.createReadStream(realFile).pipe(res);
    } catch (error) {
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to serve research figure',
      });
    }
  });

  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(__dirname, 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  if (isMongoConfigured()) {
    try {
      await connectMongo();
      console.log('MongoDB Atlas connected and indexes verified.');
    } catch (err) {
      const safeMsg = err instanceof Error ? redactMongoUri(err.message) : 'Unknown error';
      console.warn(`MongoDB Atlas startup connection warning: ${safeMsg}`);
    }
  }

  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`ETA-Forensics server listening on http://0.0.0.0:${PORT}`);
  });

  const shutdown = async () => {
    await closeMongo();
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

startServer().catch((err) => {
  console.error('Failed to start ETA-Forensics server:', err);
  process.exit(1);
});
