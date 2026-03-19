import requests
from core.base_plugin import BasePlugin
from colorama import Fore, Style

class ZombiePlugin(BasePlugin):
    def __init__(self):
        super().__init__(
            name="Zombie API Hunter & Versioning", 
            description="Detecta versiones de API expuestas y analiza su seguridad",
            risk_level="High"
        )

    def run(self, url):
        # Aseguramos que la URL base termine en /vapi
        base_url = url.rstrip('/')
        findings = []
        
        # Versiones de vAPI y versiones comunes de la industria
        versions_to_check = ["api1", "api2", "api3", "api4", "api5", "api6", "api7", "api8", "v1", "v2", "test", "beta"]

        print(f"    {Fore.CYAN}[*]{Style.RESET_ALL} Buscando endpoints en versiones antiguas...")

        for version in versions_to_check:
            # En vAPI, lo que realmente existe son los endpoints de login/user
            # Probamos la raíz y también un endpoint común para confirmar existencia
            targets = [f"{base_url}/{version}", f"{base_url}/{version}/user/login"]
            
            for target in targets:
                try:
                    # Usamos 405 (Method Not Allowed) como éxito, porque significa que la RUTA existe
                    response = requests.get(target, timeout=2)
                    
                    if response.status_code in [200, 401, 403, 405]:
                        findings.append({
                            "msg": f"Versión activa detectada: {version}",
                            "url": target,
                            "status": response.status_code
                        })
                        # Si ya la detectamos en una de las dos rutas, pasamos a la siguiente versión
                        break 
                except:
                    continue

        return findings