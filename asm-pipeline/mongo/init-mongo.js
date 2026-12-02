// Runs ONCE, on first start of an empty mongo_data volume
// (mounted at /docker-entrypoint-initdb.d by docker-compose.yml).
//
// Collections
//   domains    one document per host (key: host)  <- the asset inventory
//   scan_runs  one document per approved scan     <- audit trail + trend snapshots
//   scope      domains the operator is authorised to scan (allow-list)
//   approvals  short-lived, single-use human approvals (TTL-expired)
const dbName = 'asm';
const asm = db.getSiblingDB(dbName);

asm.createUser({
  user: process.env.MONGO_APP_USER,
  pwd: process.env.MONGO_APP_PASSWORD,
  roles: [{ role: 'readWrite', db: dbName }],
});

['domains', 'scan_runs', 'scope', 'approvals'].forEach((c) => asm.createCollection(c));

// domains: unique host key => idempotent upserts
asm.domains.createIndex({ host: 1 }, { unique: true, name: 'uniq_host' });
asm.domains.createIndex({ root_domain: 1, status: 1 }, { name: 'root_status' });
asm.domains.createIndex({ root_domain: 1, last_scan_id: 1 }, { name: 'root_scan' });
asm.domains.createIndex({ last_seen: -1 }, { name: 'last_seen' });

// scan_runs
asm.scan_runs.createIndex({ scan_id: 1 }, { unique: true, name: 'uniq_scan_id' });
asm.scan_runs.createIndex({ root_domain: 1, started_at: -1 }, { name: 'root_started' });

// scope + approvals
asm.scope.createIndex({ domain: 1 }, { unique: true, name: 'uniq_scope_domain' });
asm.approvals.createIndex({ domain: 1 }, { unique: true, name: 'uniq_approval_domain' });
asm.approvals.createIndex({ expires_at: 1 }, { expireAfterSeconds: 0, name: 'ttl_expires' });

print('ASM database initialised.');
