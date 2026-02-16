"""
Local embeddings using HuggingFace sentence-transformers.
Provides semantic similarity for log correlation.
"""

from typing import List, Optional
import numpy as np

# Try to import sentence-transformers (optional dependency)
try:
    from sentence_transformers import SentenceTransformer
    SENTENCE_TRANSFORMERS_AVAILABLE = True
except (ImportError, Exception) as e:
    SENTENCE_TRANSFORMERS_AVAILABLE = False
    SentenceTransformer = None
    print(f"Warning: sentence-transformers not available: {e}")
    print("Embeddings will be disabled. Install with: pip install sentence-transformers>=2.3.0 huggingface-hub>=0.20.0")

from config.settings import get_settings
from utils.logger import get_logger

settings = get_settings()
logger = get_logger()


class EmbeddingModel:
    """
    Local sentence embeddings for semantic similarity.
    Caches embeddings for performance.
    """
    
    def __init__(self):
        self.model: Optional[SentenceTransformer] = None
        self.cache = {}
        self.cache_hits = 0
        self.cache_misses = 0
        
        self._load_model()
    
    def _load_model(self):
        """Load local sentence transformer model."""
        if not SENTENCE_TRANSFORMERS_AVAILABLE:
            logger.warning("sentence-transformers library not available")
            logger.info("Install with: pip install sentence-transformers>=2.3.0 huggingface-hub>=0.20.0")
            self.model = None
            return
        
        try:
            logger.info(f"Loading embedding model: {settings.embedding_model}")
            self.model = SentenceTransformer(settings.embedding_model)
            logger.info("Embedding model loaded successfully")
        except Exception as e:
            logger.error(f"Failed to load embedding model: {e}")
            logger.warning("Embeddings will not be available")
            self.model = None
    
    def encode(self, texts: List[str], use_cache: bool = True) -> np.ndarray:
        """
        Encode texts to embeddings.
        Returns numpy array of embeddings.
        """
        if not self.model:
            logger.warning("Embedding model not available")
            # Return zero embeddings
            return np.zeros((len(texts), settings.embedding_dimension))
        
        # Check cache
        if use_cache:
            cached_embeddings = []
            uncached_texts = []
            uncached_indices = []
            
            for i, text in enumerate(texts):
                if text in self.cache:
                    cached_embeddings.append((i, self.cache[text]))
                    self.cache_hits += 1
                else:
                    uncached_texts.append(text)
                    uncached_indices.append(i)
                    self.cache_misses += 1
            
            # Encode uncached texts
            if uncached_texts:
                try:
                    new_embeddings = self.model.encode(uncached_texts, convert_to_numpy=True)
                    
                    # Update cache
                    if len(self.cache) < settings.embedding_cache_size:
                        for text, emb in zip(uncached_texts, new_embeddings):
                            self.cache[text] = emb
                except Exception as e:
                    logger.error(f"Encoding failed: {e}")
                    new_embeddings = np.zeros((len(uncached_texts), settings.embedding_dimension))
            else:
                new_embeddings = np.array([])
            
            # Combine cached and new embeddings
            all_embeddings = np.zeros((len(texts), settings.embedding_dimension))
            
            for i, emb in cached_embeddings:
                all_embeddings[i] = emb
            
            for i, emb in zip(uncached_indices, new_embeddings):
                all_embeddings[i] = emb
            
            return all_embeddings
        else:
            # No caching
            try:
                return self.model.encode(texts, convert_to_numpy=True)
            except Exception as e:
                logger.error(f"Encoding failed: {e}")
                return np.zeros((len(texts), settings.embedding_dimension))
    
    def encode_single(self, text: str, use_cache: bool = True) -> np.ndarray:
        """Encode single text."""
        embeddings = self.encode([text], use_cache=use_cache)
        return embeddings[0]
    
    def similarity(self, text1: str, text2: str) -> float:
        """
        Calculate cosine similarity between two texts.
        Returns similarity score 0-1.
        """
        emb1 = self.encode_single(text1)
        emb2 = self.encode_single(text2)
        
        # Cosine similarity
        similarity = np.dot(emb1, emb2) / (np.linalg.norm(emb1) * np.linalg.norm(emb2) + 1e-10)
        
        return float(similarity)
    
    def get_cache_stats(self) -> dict:
        """Get cache statistics."""
        total_requests = self.cache_hits + self.cache_misses
        hit_rate = self.cache_hits / total_requests if total_requests > 0 else 0
        
        return {
            'cache_size': len(self.cache),
            'cache_hits': self.cache_hits,
            'cache_misses': self.cache_misses,
            'hit_rate': hit_rate
        }
    
    def is_available(self) -> bool:
        """Check if embeddings are available."""
        return self.model is not None


# Global instance
_embedding_model: Optional[EmbeddingModel] = None


def get_embedding_model() -> EmbeddingModel:
    """Get embedding model singleton."""
    global _embedding_model
    if _embedding_model is None:
        _embedding_model = EmbeddingModel()
    return _embedding_model
