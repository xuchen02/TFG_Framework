import requests
import re
from core.base_plugin import BasePlugin
from colorama import Fore, Style

class BOLAScannerPlugin(BasePlugin):
    def __init__(self):
        super().__init__(
            name="BOLA / IDOR Scanner",
            description="Detecta vulnerabilidades de Autorización a Nivel de Objeto (OWASP API1)",
            risk_level="Critical"
        )

    def run(self, url, headers=None):
        findings = []
        print(f"    {Fore.MAGENTA}[DEBUG BOLA]{Style.RESET_ALL} Analizando endpoint: {url}")

        # Buscamos un número al final de la URL (ej: /user/1)
        match = re.search(r'/(\d+)/?$', url)
        if not match:
            print(f"    {Fore.YELLOW}[WARN]{Style.RESET_ALL} No se detectó un ID numérico en la URL para probar BOLA.")
            return findings

        original_id = match.group(1)
        base_url = url[:match.start(1)] # Todo hasta el ID, ej: http://.../user/

        # Probamos con los siguientes IDs (ej: si era 1, probamos 2 y 3)
        test_ids = [str(int(original_id) + 1), str(int(original_id) + 2)]

        for test_id in test_ids:
            target = f"{base_url}{test_id}"
            print(f"    {Fore.CYAN}[DEBUG BOLA]{Style.RESET_ALL} Intentando acceder al ID ajeno: {target}")
            
            try:
                # Disparamos la petición con nuestra llave de usuario normal (pentester2)
                response = requests.get(target, headers=headers, timeout=3)
                
                # Si la API nos devuelve un 200 OK y vemos que hay datos JSON válidos
                if response.status_code == 200 and "{" in response.text:
                    findings.append({
                        "msg": f"¡BOLA/IDOR Exitoso! Se pudo acceder a los datos del ID {test_id} sin autorización",
                        "url": target,
                        "status": response.status_code
                    })
                    # Con que funcione uno, ya demostramos la vulnerabilidad
                    break 
                    
            except requests.exceptions.RequestException as e:
                print(f"    {Fore.RED}[ERROR BOLA]{Style.RESET_ALL} Falla de conexión: {e}")
                continue

        return findings