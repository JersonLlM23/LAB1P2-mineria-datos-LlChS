import re
import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler


class CodeNormalizer(BaseEstimator, TransformerMixin):
    """Normaliza literales de texto y números para abstraer la estructura del código."""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        normalized = []
        for code in X:
            text = str(code)
            # Reemplazar cadenas entre comillas simples o dobles
            text = re.sub(r'(["\'])(?:(?=(\\?))\2.)*?\1', " STR_LIT ", text)
            # Reemplazar números independientes
            text = re.sub(r"\b\d+\b", " NUM_LIT ", text)
            normalized.append(text)
        return normalized


class SecuritySyntacticExtractor(BaseEstimator, TransformerMixin):
    """Extrae 14 características sintácticas y estructurales de seguridad."""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        features = []
        for code in X:
            c = str(code)
            c_lower = c.lower()

            # 1. Concatenación dinámica en consultas SQL (A05:2025 - CWE-89)
            has_dynamic_sql = int(bool(re.search(r"(select|insert|update|delete)\s+.*['\"]\s*\+", c_lower)))
            # 2. Uso de consultas parametrizadas seguras
            has_param_sql = int(bool(re.search(r"(\?\s*\)|:\w+\s*[,}]|\$\d+)", c)))
            # 3. Decoradores de ruta HTTP (NestJS / Spring)
            is_http_endpoint = int(bool(re.search(r"@(Get|Post|Put|Patch|Delete|GetMapping|PostMapping|DeleteMapping)\b", c)))
            # 4. Presencia de mecanismos de autenticación/autorización
            has_auth_guard = int(bool(re.search(r"@(UseGuards|PreAuthorize|Secured|Roles)\b", c)))
            # 5. Verificación explícita de propiedad del objeto (prevención BOLA)
            has_owner_check = int(bool(re.search(r"(ownerId|userId|user\.sub|principal\.getName|OwnerUsername)", c)))
            # 6. Ruta administrativa expuesta (/admin/)
            is_admin_route = int("/admin/" in c_lower or "'admin/" in c_lower)
            # 7. Ejecución de comandos del sistema o eval (CWE-78)
            has_cmd_exec = int(bool(re.search(r"\b(exec|execSync|ProcessBuilder|Runtime\.getRuntime)\b", c)))
            # 8. Llamadas HTTP salientes dinámicas (posible SSRF - CWE-918)
            has_outbound_http = int(bool(re.search(r"\b(axios\.|fetch\(|RestTemplate|WebClient|HttpClient)\b", c)))
            # 9. Algoritmos criptográficos débiles (CWE-327)
            has_weak_crypto = int(bool(re.search(r"\b(MD5|SHA1|SHA-1|DES|ECB)\b", c)))
            # 10. Credenciales o claves hardcodeadas (CWE-798)
            has_hardcoded_secret = int(bool(re.search(r"(password|secret|signing_key|api_key)\s*[:=]\s*['\"][^$\{]{4,}", c_lower)))
            # 11. Uso de variables de entorno seguras (${VAR})
            has_env_var = int(bool(re.search(r"\$\{[A-Z0-9_]+\}", c)))
            # 12. Contenedor ejecutándose como root (CWE-250)
            has_docker_root = int(bool(re.search(r"USER\s+root\b", c)))
            # 13. CORS abierto o modo debug activo (CWE-16)
            has_insecure_cfg = int(bool(re.search(r"(allowed-origins:\s*['\"]\*['\"]|debug:\s*true|include:\s*['\"]\*['\"])", c_lower)))
            # 14. Fuga de traza de excepción en respuesta (CWE-209)
            has_stacktrace_leak = int(bool(re.search(r"(printStackTrace|format_exc|sw\.toString\(\))", c)))

            features.append([
                has_dynamic_sql,
                has_param_sql,
                is_http_endpoint,
                has_auth_guard,
                has_owner_check,
                is_admin_route,
                has_cmd_exec,
                has_outbound_http,
                has_weak_crypto,
                has_hardcoded_secret,
                has_env_var,
                has_docker_root,
                has_insecure_cfg,
                has_stacktrace_leak,
            ])

        return np.array(features, dtype=float)


def build_feature_pipeline():
    """Construye el FeatureUnion que combina TF-IDF léxico con métricas sintácticas."""
    lexical_branch = Pipeline([
        ("normalizer", CodeNormalizer()),
        ("tfidf", TfidfVectorizer(
            ngram_range=(1, 2),
            max_features=1200,
            sublinear_tf=True,
            token_pattern=r"\b\w+\b|[^\w\s]"
        ))
    ])

    syntactic_branch = Pipeline([
        ("syntactic", SecuritySyntacticExtractor()),
        ("scaler", StandardScaler())
    ])

    return FeatureUnion([
        ("lexical", lexical_branch),
        ("syntactic", syntactic_branch)
    ])