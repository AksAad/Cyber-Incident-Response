# Local Environment Setup Guide

## Prerequisites

- Python 3.9 or higher
- pip package manager
- 4GB+ RAM recommended
- 10GB+ disk space

## Step 1: Python Environment

### Create Virtual Environment (Recommended)

```bash
# Navigate to project directory
cd Barclays_Hackathon

# Create virtual environment
python -m venv venv

# Activate virtual environment
# Windows:
venv\Scripts\activate
# Linux/Mac:
source venv/bin/activate
```

### Install Python Dependencies

```bash
pip install -r requirements.txt
```

This will install all required packages including:
- PyOD for anomaly detection
- tsfresh for time-series features
- Elasticsearch client
- LangChain/LangGraph
- Transformers and sentence-transformers
- Ollama Python bindings
- Rich for CLI formatting

## Step 2: Elasticsearch Setup (Optional)

Elasticsearch provides persistent storage. The system works without it in fallback mode.

### Download and Install

**Option A: Docker (Easiest)**
```bash
docker run -d --name elasticsearch \
  -p 9200:9200 -p 9300:9300 \
  -e "discovery.type=single-node" \
  -e "xpack.security.enabled=false" \
  elasticsearch:8.11.0
```

**Option B: Native Installation**
1. Download from: https://www.elastic.co/downloads/elasticsearch
2. Extract to a local directory
3. Run: `bin/elasticsearch` (Linux/Mac) or `bin\elasticsearch.bat` (Windows)

### Verify Installation

```bash
curl http://localhost:9200
```

You should see a JSON response with cluster information.

## Step 3: Ollama Setup (Optional)

Ollama powers the AI features. The system works without it using rule-based fallbacks.

### Install Ollama

**Windows:**
1. Download from: https://ollama.ai/download/windows
2. Run the installer
3. Ollama runs as a service

**Linux:**
```bash
curl -fsSL https://ollama.ai/install.sh | sh
```

**Mac:**
```bash
brew install ollama
```

### Pull a Model

```bash
# Recommended: LLaMA 3 (4GB download)
ollama pull llama3

# Alternative: Mistral (lighter weight)
ollama pull mistral

# Alternative: Qwen
ollama pull qwen
```

### Verify Installation

```bash
ollama list
```

Should show your downloaded models.

### Test Ollama

```bash
curl http://localhost:11434/api/tags
```

## Step 4: Configure the System

### Create .env File (Optional)

Create `.env` in project root:

```bash
# Elasticsearch
elasticsearch_host=localhost
elasticsearch_port=9200

# Ollama
ollama_host=http://localhost:11434
ollama_model=llama3

# Logging
log_level=INFO
```

### Verify Offline Mode

The system will validate all services point to localhost on startup.

## Step 5: Initialize the System

### Create Log Directories

```bash
mkdir logs
```

### First Run

```bash
python main.py
```

You should see:
```
╔══════════════════════════════════════════════════════════════════╗
║    Offline AI-Assisted Cyber Incident Response System           ║
║                Banking-Grade Security Tool                        ║
╠══════════════════════════════════════════════════════════════════╣
║  Type 'help' for available commands                              ║
║  Type 'exit' to quit                                              ║
╚══════════════════════════════════════════════════════════════════╝

[CYBER-IR] >
```

## Step 6: Test with Sample Data

```bash
# In the CLI:
[CYBER-IR] > ingest sample_data/banking_logs.json
[CYBER-IR] > ingest sample_data/edr_events.csv
[CYBER-IR] > analyze
[CYBER-IR] > incidents
[CYBER-IR] > stats
```

## Troubleshooting

### Elasticsearch Connection Failed

**Symptom:** "Elasticsearch unavailable, using in-memory storage"
**Solution:** This is normal if ES not installed. System continues working.
**To Fix:** Install Elasticsearch and ensure it's running on localhost:9200

### Ollama Not Available

**Symptom:** Setup instructions printed, system uses rule-based mode
**Solution:** Install Ollama and pull a model
**Verify:** `curl http://localhost:11434/api/tags`

### Import Errors

**Symptom:** `ModuleNotFoundError`
**Solution:** 
```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### Slow Performance

**Symptom:** Analysis takes very long
**Solutions:**
- Reduce log volume in initial tests
- Use CSV instead of JSON for large datasets
- Increase system RAM allocation
- Disable tsfresh features temporarily

### Out of Memory

**Symptom:** Process killed or memory errors
**Solutions:**
- Process logs in smaller batches
- Adjust `max_log_batch_size` in settings
- Reduce `correlation_time_window_minutes`
- Use lighter Ollama model (mistral instead of llama3)

## Performance Optimization

### For Fast Analysis:
1. Use Elasticsearch (vs in-memory)
2. Enable GPU for transformers (if available)
3. Use lighter embedding model
4. Reduce correlation time windows

### For Minimal Resources:
1. Use in-memory storage (no ES)
2. Skip Ollama (rule-based mode)
3. Disable tsfresh features
4. Process fewer logs

## Security Checklist

- [ ] Verify all services on localhost
- [ ] No external network configuration
- [ ] Firewall blocks outbound connections (optional)
- [ ] Audit logs enabled
- [ ] Resource limits configured

## Next Steps

1. Ingest historical logs to build baselines
2. Configure asset criticality lists
3. Customize correlation parameters
4. Set up automated analysis schedules
5. Review and tune fidelity weights

## Getting Help

Check the main README.md for:
- Architecture overview
- Command reference
- Use cases
- Configuration options
