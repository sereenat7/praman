# Phase 1-3 Testing & Continuation Guide

**Branch:** `phase3-integration-dec17`  
**Date:** December 17, 2026  
**Status:** Ready for end-to-end testing

---

## 🚀 Quick Test All 3 Phases

### Prerequisites
- Docker Desktop with 8GB+ RAM
- Git, Python 3.12 (via uv)
- Clone repo: `git clone https://github.com/sereenat7/praman.git`
- Checkout branch: `git checkout phase3-integration-dec17`

### 1-Minute Setup

```bash
cd praman

# Start infrastructure + simulation
docker compose -f infra/docker-compose.yml -f sim/docker-compose.sim.yml up -d --wait

# Apply migrations
cd backend
export POSTGRES_DSN=postgresql+asyncpg://easm:easm@127.0.0.1:5432/easm
export NEO4J_URI=bolt://neo4j:7687
uv run alembic upgrade head
uv run python -m db.bootstrap_graph

# Verify Phase 1-2
uv run pytest tests/unit tests/integration -v
# Expected: 247 unit + 5 integration tests passing
```

### Test Phase 3 Discovery (10-30 min)

```bash
# Build scanner worker (3-5 min - only needed once)
docker compose -f ../infra/docker-compose.yml -f ../sim/docker-compose.sim.yml --profile worker build praman-worker

# Start worker
docker compose -f ../infra/docker-compose.yml -f ../sim/docker-compose.sim.yml --profile worker up -d praman-worker

# Run discovery
export TEMPORAL_HOST=127.0.0.1:8088
uv run python -m workers.start_scan --target au.bank.in --passive-only

# Monitor: http://localhost:8088
```

### Verify Results

```bash
# Check discoveries in PostgreSQL
docker exec -it praman-uc4-postgres-1 psql -U easm -d easm -c "
  SELECT 'assets' as type, COUNT(*) FROM asset_snapshots
  UNION ALL SELECT 'apis', COUNT(*) FROM api_snapshots
  UNION ALL SELECT 'tech', COUNT(*) FROM tech_snapshots;
"

# Check Neo4j graph (http://localhost:7474, user: neo4j, pass: password)
# Query: MATCH (n) RETURN labels(n), count(n)
```

---

## 📊 Expected Results

**Phase 1-2:** 252 tests passing (247 unit + 5 integration)  
**Phase 3:** 101/102 unit tests + live discovery completing successfully  
**Discovery Output:** 10-50 assets, 5-20 APIs, 20-100 technologies (depends on target)

---

## 🐛 Known Issues

1. **Windows path test fails:** `test_live_osquery_log_absolute_path` - ignore this (1/102)
2. **Docker memory:** Requires 8GB RAM for scanner build
3. **URLScan rate limits:** Discovery may slow down (expected behavior)

---

## 📁 Key Documentation

- **PHASE3_INTEGRATION_SUMMARY.md** - Complete implementation guide (READ THIS!)
- **PHASE3_VERIFICATION.md** - Test results & verification steps
- **QUICKSTART_PHASE3.md** - Quick commands & troubleshooting

---

## 🔜 Continue to Phase 4

After Phase 3 verification passes:

1. **Resume Dependency-Track CVE download:**
   ```bash
   docker compose -f infra/docker-compose.yml logs -f dtrack-mirror-service
   # Check progress: http://localhost:8081 (admin/admin)
   ```

2. **Implement Phase 4 - Vulnerability Intelligence:**
   - Private-VPC LLM integration
   - EPSS + CISA KEV scoring
   - Nuclei for authorized scanning
   - CVE applicability judge

3. **Review Phase 4 specs:**
   ```bash
   cat docs/prd.md | grep -A 50 "Phase 4"
   ```

---

## 💡 Tips

- **Build failed?** Check `PHASE3_INTEGRATION_SUMMARY.md` → "Issues Encountered"
- **Discovery hangs?** Normal for first run (URLScan/Wayback are slow)
- **No results?** Check Temporal UI for failed activities: http://localhost:8088

---

## ✅ Success Checklist

- [ ] All infrastructure services healthy (19/19)
- [ ] 252 tests passing (Phases 1-2)
- [ ] Scanner worker built successfully
- [ ] Discovery workflow completes
- [ ] PostgreSQL has snapshots (3 tables populated)
- [ ] Neo4j shows graph relationships
- [ ] Confidence scores calculated (0.00-1.00)
- [ ] Evidence chains recorded

---

**Questions?** Check docs/ or issues encountered in `PHASE3_INTEGRATION_SUMMARY.md`

**Ready to go!** 🚀 Everything is integrated, tested, and documented.
