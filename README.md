# Offline AI-Assisted Cyber Incident Response System

A fully offline, autonomous AI-assisted incident response platform designed for banking-grade secure environments. Combines anomaly detection, behavioral analytics, and local AI to prioritize and respond to security incidents without external dependencies.

## 🎯 Features

- **100% Offline Operation** - Zero external API calls, no cloud dependencies
- **AI-Powered Analysis** - Local LLM (Ollama) with graceful degradation
- **Anomaly Detection** - PyOD ensemble models (IsolationForest, COPOD, ECOD, HBOS)
- **Behavioral Analytics (UEBA)** - User and entity baseline profiling
- **Multi-Method Correlation** - Temporal, entity overlap, semantic similarity, attack chain detection
- **Fidelity Ranking** - Multi-factor scoring for alert prioritization
- **Automated Playbooks** - NIST-style incident response procedures
- **Terminal CLI** - Rich, interactive interface for SOC analysts
- **Flexible Log Ingestion** - JSON, CSV, syslog, plaintext support

## 📋 Requirements

- Python 3.9+
- Local Elasticsearch instance (optional - falls back to in-memory)
- Local Ollama runtime (optional - falls back to rule-based)

## 🚀 Quick Start

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

### 2. Setup Local Services (Optional but Recommended)

**Elasticsearch:**
```bash
# Download and run Elasticsearch locally
# Visit: https://www.elastic.co/downloads/elasticsearch
```

**Ollama** (for AI features):
```bash
# Install Ollama
# Visit: https://ollama.ai

# Pull a compatible model
ollama pull llama3
# OR
ollama pull mistral
```

### 3. Run the System

```bash
python main.py
```

## 💻 Usage

Once started, you'll see the interactive CLI:

```
╔══════════════════════════════════════════════════════════════════╗
║    Offline AI-Assisted Cyber Incident Response System           ║
║                Banking-Grade Security Tool                        ║
╚══════════════════════════════════════════════════════════════════╝

[CYBER-IR] > 
```

### Available Commands

**Ingest Logs:**
```bash
ingest sample_data/banking_logs.json
ingest sample_data/edr_events.csv
```

**Run Analysis:**
```bash
analyze              # Analyze last 24 hours
analyze 168          # Analyze last week
```

**View Incidents:**
```bash
incidents            # List all incidents
incidents HIGH       # Filter by severity
incidents CRITICAL
```

**View Playbook:**
```bash
playbook INC-20260216-a3f2b1c8
```

**Explain Incident:**
```bash
explain INC-20260216-a3f2b1c8
```

**System Stats:**
```bash
stats
```

**Exit:**
```bash
exit
```

## 🏗️ Architecture

```
project/
├── main.py                      # Entry point
├── config/
│   └── settings.py              # Configuration
├── ingestion/
│   ├── parser.py                # Multi-format parser
│   ├── normalizer.py            # Schema normalizer
│   └── loaders.py               # Batch loader
├── storage/
│   └── elastic_client.py        # Elasticsearch + fallback
├── analytics/
│   ├── anomaly_detection.py     # PyOD ensemble
│   ├── behavior_analytics.py    # UEBA system
│   ├── feature_engineering.py   # tsfresh features
│   └── correlation_engine.py    # Event correlation
├── ai/
│   ├── llm_interface.py         # Ollama integration
│   ├── embeddings.py            # Sentence transformers
│   ├── agent_graph.py           # LangGraph orchestration
│   └── playbook_generator.py    # Response procedures
├── scoring/
│   └── fidelity_ranker.py       # Multi-factor scoring
├── workflows/
│   └── incident_pipeline.py     # Full pipeline
├── cli/
│   └── shell.py                 # Terminal interface
└── sample_data/
    ├── banking_logs.json        # Test data
    └── edr_events.csv           # Test data
```

## 🔒 Security Features

- **No External Network Calls** - All processing local
- **Input Sanitization** - Defensive parsing of logs
- **Resource Limits** - Bounded memory and inference time
- **Audit Logging** - Complete decision trail
- **Localhost Validation** - Ensures offline configuration

## 🧠 AI Components

### With Ollama Available:
- Incident classification
- Natural language summaries
- Context-aware explanations
- Adaptive playbook generation

### Without Ollama (Fallback):
- Rule-based classification
- Template-driven summaries
- Heuristic explanations
- Standard playbooks

## 📊 Incident Scoring

Fidelity score combines:
- **Anomaly Score (30%)** - PyOD ensemble confidence
- **UEBA Score (25%)** - Behavioral deviation
- **Asset Criticality (15%)** - Resource importance
- **Attack Chain (20%)** - Multi-stage progression
- **Event Rarity (10%)** - Unusual event types

## 🎯 Use Cases

- Banking SOC operations
- Air-gapped environments
- Compliance-restricted networks
- High-security data centers
- Offline threat hunting

## 📝 Configuration

Edit `config/settings.py` or create `.env`:

```python
# Elasticsearch
elasticsearch_host=localhost
elasticsearch_port=9200

# Ollama LLM
ollama_host=http://localhost:11434
ollama_model=llama3

# Anomaly Detection
anomaly_contamination=0.1
anomaly_threshold=0.7

# UEBA
ueba_baseline_window_days=30
ueba_deviation_threshold=2.5

# Correlation
correlation_time_window_minutes=30
correlation_similarity_threshold=0.75
```

## 🧪 Testing

Ingest sample data:
```bash
python main.py
> ingest sample_data/banking_logs.json
> analyze
> incidents
```

## 📚 Documentation

- All components have detailed docstrings
- Code follows secure-by-design principles
- Clean, readable implementation
- Type hints throughout

## 🔧 Troubleshooting

**Elasticsearch not connecting:**
- System automatically falls back to in-memory storage
- Check if Elasticsearch is running on localhost:9200

**Ollama not available:**
- System falls back to rule-based analysis
- Install Ollama and pull a model
- Verify service at http://localhost:11434

**No incidents detected:**
- Ensure logs are ingested: `stats`
- Check log format compatibility
- Verify time window: `analyze 168`

## 🛡️ Production Deployment

1. Setup local Elasticsearch cluster
2. Install and configure Ollama
3. Build behavioral baselines (30 days of normal traffic)
4. Configure asset criticality lists
5. Customize correlation windows
6. Set appropriate resource limits
7. Enable audit logging
8. Test with realistic log volumes

## 📄 License

This is a demonstration/educational project for building offline security tools.

## 👥 Support

For issues or questions about the system architecture, refer to the inline documentation and code comments.

---

**Built for offline banking security operations** 🏦🔐
