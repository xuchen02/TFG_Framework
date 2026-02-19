import requests
from core.base_plugin import BasePlugin

class ZombiePlugin(BasePlugin):
    def __init__(self):
        # Inicializamos la clase padre con los metadatos
        super().__init__(
            name="Zombie API Hunter", 
            description="Busca versiones antiguas expuestas (v1, beta, test)",
            risk_level="Medium"
        )

    def run(self, url):
        # Limpiamos la URL para evitar dobles slashes
        base_url = url.rstrip('/')
        findings = []
        
        # Diccionario de versiones a probar
        # En el futuro, esto podría leerse de un archivo de configuración
        versions_to_check = ["v1", "v2", "v3", "beta", "api/v1", "test"]

        for version in versions_to_check:
            # Construimos la URL candidata. Ej: http://objetivo.com/v1
            target = f"{base_url}/{version}"
            
            try:
                # Timeout de 2s para no bloquear el programa si el servidor es lento
                response = requests.get(target, timeout=2)
                
                # Si responde 200 OK o 401 Unauthorized, existe.
                # Si fuera 404, es que no existe.
                if response.status_code in [200, 401, 403]:
                    findings.append({
                        "msg": f"Posible versión API detectada: {version}",
                        "url": target,
                        "status": response.status_code
                    })
            except requests.exceptions.RequestException:
                # Si falla la conexión (host inalcanzable), ignoramos silenciosamente
                continue

        return findings