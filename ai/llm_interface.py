"""
Local LLM interface using Ollama.
Provides AI-powered analysis with graceful degradation.
"""

from typing import Dict, Any, List, Optional
import ollama
from config.settings import get_settings
from utils.logger import get_logger

settings = get_settings()
logger = get_logger()


class OllamaInterface:
    """
    Interface to local Ollama LLM runtime.
    Provides text generation with fallback to rule-based templates.
    """
    
    def __init__(self):
        self.available = False
        self.current_model = None
        self.client = None
        
        if settings.llm_enabled:
            self._initialize()
        else:
            logger.info("LLM disabled in configuration")
    
    def _initialize(self):
        """Initialize connection to Ollama."""
        try:
            # Test connection
            self.client = ollama.Client(host=settings.get_ollama_url())
            
            # Try primary model
            available_models = self._list_models()
            
            if settings.ollama_model in available_models:
                self.current_model = settings.ollama_model
                self.available = True
                logger.info(f"Connected to Ollama using model: {self.current_model}")
            else:
                # Try fallback models
                for fallback_model in settings.ollama_fallback_models:
                    if fallback_model in available_models:
                        self.current_model = fallback_model
                        self.available = True
                        logger.info(f"Using fallback model: {self.current_model}")
                        break
            
            if not self.available:
                logger.warning("No compatible Ollama models found")
                self._print_setup_instructions()
            
        except Exception as e:
            logger.warning(f"Failed to connect to Ollama: {e}")
            self._print_setup_instructions()
            self.available = False
    
    def _list_models(self) -> List[str]:
        """List available Ollama models."""
        try:
            models_response = self.client.list()
            model_names = [model['name'].split(':')[0] for model in models_response['models']]
            return model_names
        except Exception as e:
            logger.error(f"Failed to list models: {e}")
            return []
    
    def _print_setup_instructions(self):
        """Print instructions for setting up Ollama."""
        instructions = """
╔════════════════════════════════════════════════════════════════╗
║              OLLAMA SETUP INSTRUCTIONS                         ║
╠════════════════════════════════════════════════════════════════╣
║ The system requires a local Ollama instance for AI features.  ║
║                                                                ║
║ 1. Install Ollama:                                            ║
║    - Visit: https://ollama.ai                                 ║
║    - Download and install for your OS                         ║
║                                                                ║
║ 2. Pull a compatible model:                                   ║
║    $ ollama pull llama3                                       ║
║    OR                                                          ║
║    $ ollama pull mistral                                      ║
║                                                                ║
║ 3. Verify Ollama is running:                                  ║
║    $ ollama list                                              ║
║                                                                ║
║ 4. Ollama will run on: http://localhost:11434                ║
║                                                                ║
║ The system will continue in degraded mode using rule-based    ║
║ templates until Ollama is available.                          ║
╚════════════════════════════════════════════════════════════════╝
        """
        logger.info(instructions)
        print(instructions)
    
    def generate(self, prompt: str, system_prompt: Optional[str] = None) -> str:
        """
        Generate text using LLM or fallback template.
        Returns generated text.
        """
        if not self.available or not self.client:
            logger.debug("LLM unavailable, using fallback")
            return self._fallback_response(prompt)
        
        try:
            messages = []
            
            if system_prompt:
                messages.append({
                    'role': 'system',
                    'content': system_prompt
                })
            
            messages.append({
                'role': 'user',
                'content': prompt
            })
            
            response = self.client.chat(
                model=self.current_model,
                messages=messages,
                options={
                    'temperature': settings.ollama_temperature,
                    'num_predict': settings.ollama_max_tokens
                }
            )
            
            return response['message']['content']
            
        except Exception as e:
            logger.error(f"LLM generation failed: {e}")
            return self._fallback_response(prompt)
    
    def _fallback_response(self, prompt: str) -> str:
        """Rule-based fallback when LLM unavailable."""
        return f"[RULE-BASED MODE] Analysis needed for: {prompt[:100]}..."
    
    def summarize_incident(self, incident: Dict[str, Any]) -> str:
        """Generate incident summary."""
        prompt = f"""
Analyze this security incident and provide a concise summary.

Incident Details:
- Event Count: {incident.get('event_count', 0)}
- Entities: {incident.get('entities', {})}
- Fidelity Score: {incident.get('fidelity_score', 0):.2f}
- Anomaly Score: {incident.get('anomaly_score', 0):.2f}

Provide a 2-3 sentence summary of what occurred.
"""
        
        system_prompt = "You are a cybersecurity analyst assistant. Provide clear, concise analysis."
        
        return self.generate(prompt, system_prompt)
    
    def classify_incident(self, incident: Dict[str, Any]) -> str:
        """Classify incident type."""
        if not self.available:
            # Rule-based classification
            event_types = [e.get('event_type', '') for e in incident.get('events', [])]
            if any('auth' in et.lower() for et in event_types):
                return "Authentication Anomaly"
            elif any('exec' in et.lower() for et in event_types):
                return "Suspicious Execution"
            elif any('network' in et.lower() for et in event_types):
                return "Network Anomaly"
            else:
                return "General Security Event"
        
        prompt = f"""
Classify this security incident into one category:
- Authentication Anomaly
- Privilege Escalation
- Lateral Movement
- Data Exfiltration
- Malware Execution
- Network Anomaly
- Reconnaissance
- General Security Event

Incident: {incident.get('summary', '')}
Event Types: {[e.get('event_type') for e in incident.get('events', [])[:5]]}

Return only the category name.
"""
        
        return self.generate(prompt, "You are a security incident classifier.")
    
    def explain_reasoning(self, incident: Dict[str, Any]) -> str:
        """Generate explanation for incident ranking."""
        prompt = f"""
Explain why this incident has a high fidelity score.

Fidelity Score: {incident.get('fidelity_score', 0):.2f}
Anomaly Score: {incident.get('anomaly_score', 0):.2f}
UEBA Score: {incident.get('ueba_score', 0):.2f}
Event Count: {incident.get('event_count', 0)}

Provide a brief explanation of the key risk factors.
"""
        
        if not self.available:
            # Rule-based explanation
            reasons = []
            if incident.get('anomaly_score', 0) > 0.7:
                reasons.append("High anomaly score detected")
            if incident.get('ueba_score', 0) > 0.7:
                reasons.append("Significant behavioral deviation")
            if incident.get('event_count', 0) > 10:
                reasons.append("Large number of related events")
            
            return "; ".join(reasons) if reasons else "Moderate risk indicators"
        
        return self.generate(prompt, "You are a security analyst explaining risk assessment.")
    
    def is_available(self) -> bool:
        """Check if LLM is available."""
        return self.available


# Global instance
_ollama_interface: Optional[OllamaInterface] = None


def get_llm_interface() -> OllamaInterface:
    """Get Ollama interface singleton."""
    global _ollama_interface
    if _ollama_interface is None:
        _ollama_interface = OllamaInterface()
    return _ollama_interface
