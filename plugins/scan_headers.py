import requests
from core.base_plugin import BasePlugin

class SecurityHeadersPlugin(BasePlugin):
    def __init__(self):
        super().__init__(
            name="Security Headers Monitor",
            description="Verifica la falta de cabeceras de seguridad HTTP (API8:2023)",
            risk_level="Low"
        )

    def run(self, url):
        findings = []
        
        try:
            # Hacemos una petición simple (HEAD es más rápido que GET porque no baja el cuerpo)
            response = requests.head(url, timeout=3)
        except requests.exceptions.RequestException:
            return []

        # Lista de cabeceras que DEBERÍAN estar presentes en una API segura
        required_headers = [
            "X-Content-Type-Options",  # Evita MIME-sniffing
            "X-Frame-Options",         # Evita Clickjacking
            "Strict-Transport-Security", # Fuerza HTTPS
            "Content-Security-Policy"  # Evita XSS
        ]

        missing_headers = []

        for header in required_headers:
            # Comprobamos si la cabecera está en la respuesta del servidor
            if header not in response.headers:
                missing_headers.append(header)

        # Si faltan cabeceras, reportamos
        if missing_headers:
            findings.append({
                "msg": f"Faltan cabeceras de seguridad críticas: {', '.join(missing_headers)}",
                "url": url,
                "status": response.status_code
            })

        return findings