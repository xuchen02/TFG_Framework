import requests
from core.base_plugin import BasePlugin
from colorama import Fore, Style

class SQLInjectionPlugin(BasePlugin):
    def __init__(self):
        super().__init__(
            name="SQL Injection Scanner",
            description="Detecta inyecciones SQL en parámetros GET y cuerpos POST (OWASP API8)",
            risk_level="Critical"
        )

    def run(self, url, headers=None):
        findings = []
        
        # Payloads letales para romper la sintaxis SQL
        payloads = ["'", '"', "')", "admin' OR 1=1 -- "]
        
        # Chivatos (Firmas de error que confirman la vulnerabilidad)
        sql_errors = [
            "SQL syntax",
            "mysql_fetch",
            "check the manual that corresponds to your MySQL",
            "ORA-01756",
            "SQLite Error",
            "SQLSTATE" 
        ]

        print(f"    {Fore.MAGENTA}[DEBUG SQL]{Style.RESET_ALL} Probando inyecciones sobre: {url}")

        # ESTRATEGIA 1: Si es un Login, atacamos por POST con JSON
        if "login" in url.lower():
            print(f"    {Fore.CYAN}[DEBUG SQL]{Style.RESET_ALL} Detectado endpoint de Login. Cambiando a modo POST JSON...")
            if not headers:
                headers = {}
            headers["Content-Type"] = "application/json"

            for payload in payloads:
                # Fabricamos el JSON venenoso
                malicious_json = {"username": payload, "password": "password123"}
                
                try:
                    response = requests.post(url, headers=headers, json=malicious_json, timeout=3)
                    
                    for error in sql_errors:
                        if error.lower() in response.text.lower():
                            findings.append({
                                "msg": f"¡SQLi Crítica en POST! Base de datos expuesta (Payload: {payload})",
                                "url": url,
                                "status": response.status_code,
                                "evidence": error
                            })
                            break 
                except requests.exceptions.RequestException:
                    continue

        # ESTRATEGIA 2: Si es una URL normal, atacamos por GET (El código que ya tenías)
        else:
            for char in payloads:
                target = f"{url}{char}"
                try:
                    response = requests.get(target, headers=headers, timeout=3)
                    
                    for error in sql_errors:
                        if error.lower() in response.text.lower():
                            findings.append({
                                "msg": f"Posible SQL Injection en GET (Payload: {char})",
                                "url": target,
                                "status": response.status_code,
                                "evidence": error
                            })
                            break 
                except requests.exceptions.RequestException:
                    continue

        return findings