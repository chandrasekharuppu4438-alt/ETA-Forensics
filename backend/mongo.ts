import {
  ClientSession,
  Db,
  Document,
  Filter,
  MongoClient,
  MongoClientOptions,
} from 'mongodb';

let cachedClient: MongoClient | null = null;
let cachedDb: Db | null = null;
let indexesEnsured = false;

export interface MongoHealthStatus {
  configured: boolean;
  connected: boolean;
  database: string;
  latency_ms: number | null;
  error: string | null;
}

export function getMongoDatabaseName(): string {
  const name = (process.env.MONGODB_DATABASE || 'eta_forensics').trim();
  return name || 'eta_forensics';
}

export function isMongoConfigured(): boolean {
  const uri = (process.env.MONGODB_URI || '').trim();
  if (!uri) return false;
  const lower = uri.toLowerCase();
  return (
    !lower.includes('<username>') &&
    !lower.includes('<password>') &&
    !lower.includes('<cluster>')
  );
}

export function redactMongoUri(text: string): string {
  return text.replace(/(mongodb(?:\+srv)?:\/\/)([^:@/\s]+):([^@/\s]+)@/gi, '$1***:***@');
}

function sanitizeMongoError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return redactMongoUri(raw);
}

export async function connectMongo(options: MongoClientOptions = {}): Promise<Db> {
  if (cachedDb && cachedClient) {
    return cachedDb;
  }
  const uri = (process.env.MONGODB_URI || '').trim();
  if (!isMongoConfigured()) {
    throw new Error('MONGODB_URI is not configured.');
  }

  const client = new MongoClient(uri, {
    serverSelectionTimeoutMS: 5000,
    connectTimeoutMS: 5000,
    maxPoolSize: 20,
    ...options,
  });

  try {
    await client.connect();
    const db = client.db(getMongoDatabaseName());
    await db.command({ ping: 1 });
    cachedClient = client;
    cachedDb = db;
    if (!indexesEnsured) {
      await ensureMongoIndexes(db);
      indexesEnsured = true;
    }
    return db;
  } catch (err) {
    await client.close().catch(() => undefined);
    throw new Error(`MongoDB connection failed: ${sanitizeMongoError(err)}`);
  }
}

export function getMongoClient(): MongoClient | null {
  return cachedClient;
}

export async function getMongoDb(): Promise<Db> {
  return connectMongo();
}

export async function ensureMongoIndexes(db: Db): Promise<void> {
  const indexSpecs: Array<{
    collection: string;
    keys: Record<string, 1 | -1>;
    unique?: boolean;
  }> = [
    { collection: 'investigations', keys: { investigation_id: 1 }, unique: true },
    { collection: 'evidence_files', keys: { evidence_id: 1 }, unique: true },
    { collection: 'evidence_files', keys: { investigation_id: 1, sha256_hash: 1 }, unique: true },
    { collection: 'evidence_verifications', keys: { verification_id: 1 }, unique: true },
    { collection: 'evidence_verifications', keys: { investigation_id: 1, evidence_id: 1, verified_at: -1 } },
    { collection: 'extraction_runs', keys: { run_id: 1 }, unique: true },
    { collection: 'extraction_runs', keys: { investigation_id: 1, evidence_id: 1 } },
    { collection: 'forensic_events', keys: { event_id: 1 }, unique: true },
    { collection: 'forensic_events', keys: { investigation_id: 1, observed_timestamp_utc: 1 } },
    { collection: 'time_anchors', keys: { anchor_id: 1 }, unique: true },
    { collection: 'time_anchors', keys: { investigation_id: 1, anchor_type: 1 } },
    { collection: 'clock_offset_estimates', keys: { estimate_id: 1 }, unique: true },
    { collection: 'clock_offset_estimates', keys: { investigation_id: 1, anchor_id: 1 } },
    { collection: 'temporal_windows', keys: { window_id: 1 }, unique: true },
    { collection: 'temporal_windows', keys: { investigation_id: 1, run_id: 1 } },
    { collection: 'temporal_boundaries', keys: { boundary_id: 1 }, unique: true },
    { collection: 'temporal_boundaries', keys: { investigation_id: 1, run_id: 1 } },
    { collection: 'temporal_anomalies', keys: { anomaly_id: 1 }, unique: true },
    { collection: 'temporal_anomalies', keys: { investigation_id: 1, severity: 1 } },
    { collection: 'ntfs_detection_findings', keys: { finding_id: 1 }, unique: true },
    { collection: 'ntfs_detection_findings', keys: { investigation_id: 1, severity: 1 } },
    { collection: 'ml_models', keys: { model_id: 1 }, unique: true },
    { collection: 'ml_models', keys: { investigation_id: 1 } },
    { collection: 'temporal_anomaly_predictions', keys: { prediction_id: 1 }, unique: true },
    { collection: 'temporal_anomaly_predictions', keys: { investigation_id: 1, run_id: 1 } },
    { collection: 'timeline_events_cache', keys: { timeline_event_id: 1 }, unique: true },
    { collection: 'timeline_events_cache', keys: { investigation_id: 1, observed_timestamp_utc: 1 } },
    { collection: 'knowledge_documents', keys: { document_id: 1 }, unique: true },
    { collection: 'knowledge_documents', keys: { investigation_id: 1, sha256_hash: 1 } },
    { collection: 'ai_investigation_sessions', keys: { session_id: 1 }, unique: true },
    { collection: 'ai_investigation_sessions', keys: { investigation_id: 1, updated_at: -1 } },
    { collection: 'ai_investigation_explanations', keys: { explanation_id: 1 }, unique: true },
    { collection: 'ai_investigation_explanations', keys: { investigation_id: 1, session_id: 1 } },
    { collection: 'forensic_reports', keys: { report_id: 1 }, unique: true },
    { collection: 'forensic_reports', keys: { investigation_id: 1, generated_at: -1 } },
    { collection: 'forensic_report_integrity', keys: { integrity_id: 1 }, unique: true },
    { collection: 'forensic_report_integrity', keys: { investigation_id: 1, report_id: 1 } },
    { collection: 'audit_logs', keys: { investigation_id: 1, timestamp: -1 } },
    { collection: 'migration_runs', keys: { migration_id: 1 }, unique: true },
  ];

  for (const spec of indexSpecs) {
    await db
      .collection(spec.collection)
      .createIndex(spec.keys, { unique: Boolean(spec.unique), background: true });
  }
}

export async function checkMongoHealth(): Promise<MongoHealthStatus> {
  const database = getMongoDatabaseName();
  if (!isMongoConfigured()) {
    return {
      configured: false,
      connected: false,
      database,
      latency_ms: null,
      error: 'MONGODB_URI is not configured.',
    };
  }

  const start = Date.now();
  try {
    const db = await connectMongo();
    await db.command({ ping: 1 });
    return {
      configured: true,
      connected: true,
      database,
      latency_ms: Date.now() - start,
      error: null,
    };
  } catch (err) {
    return {
      configured: true,
      connected: false,
      database,
      latency_ms: Date.now() - start,
      error: sanitizeMongoError(err),
    };
  }
}

export function scopeByInvestigation<T extends Document>(
  investigationId: string,
  filter: Filter<T> = {}
): Filter<T> {
  const cleanId = investigationId.trim();
  if (!cleanId) {
    throw new Error('investigation_id is required for investigation-scoped queries.');
  }
  return { ...filter, investigation_id: cleanId } as Filter<T>;
}

export async function withMongoTransaction<T>(
  operation: (db: Db, session: ClientSession) => Promise<T>
): Promise<T> {
  const db = await connectMongo();
  if (!cachedClient) {
    throw new Error('MongoDB client is not connected.');
  }
  const session = cachedClient.startSession();
  try {
    let result!: T;
    await session.withTransaction(async () => {
      result = await operation(db, session);
    });
    return result;
  } finally {
    await session.endSession();
  }
}

export async function closeMongo(): Promise<void> {
  if (cachedClient) {
    await cachedClient.close();
    cachedClient = null;
    cachedDb = null;
    indexesEnsured = false;
  }
}
