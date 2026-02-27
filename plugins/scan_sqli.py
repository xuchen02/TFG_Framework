import requests
from core.base_plugin import BasePlugin
from colorama import Fore, Style

class SQLInjectionPlugin(BasePlugin):
    def __init__(self):
        super().__init__(
            name="SQL Injection Scanner",
            description="Detecta inyecciones SQL basadas en errores (OWASP API1)",
            risk_level="Critical"
        )

    # Añadimos el parámetro opcional 'headers'
    def run(self, url, headers=None):
        """
        Prueba inyección SQL básica añadiendo caracteres especiales al final de la URL.
        """
        findings = []
        
        # Payloads: Comilla simple y doble
        payloads = ["'", '"', "')"]
        
        # Errores que buscamos en la respuesta (Chivatos)
        sql_errors = [
            "SQL syntax",
            "mysql_fetch",
            "check the manual that corresponds to your MySQL",
            "ORA-01756",
            "SQLite Error",
            "SQLSTATE" # <- ¡CRUCIAL! El chivato de Laravel/Eloquent
        ]

        print(f"    {Fore.MAGENTA}[DEBUG SQL]{Style.RESET_ALL} Probando inyecciones sobre: {url}")

        for char in payloads:
            target = f"{url}{char}"
            
            try:
                # Le inyectamos las cabeceras a la petición
                response = requests.get(target, headers=headers, timeout=3)
                
                # Buscamos si el servidor devuelve un error de base de datos
                for error in sql_errors:
                    if error.lower() in response.text.lower():
                        findings.append({
                            "msg": f"Posible SQL Injection detectada (Payload: {char})",
                            "url": target,
                            "status": response.status_code,
                            "evidence": error # Guardamos qué error lo delató
                        })
                        break 
                        
            except requests.exceptions.RequestException:
                continue

        return findings