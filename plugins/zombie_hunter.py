import requests
from core.base_plugin import BasePlugin
from colorama import Fore, Style

class ZombiePlugin(BasePlugin):
    def __init__(self):
        super().__init__(
            name="Zombie API Hunter & Versioning", 
            description="Detecta APIs obsoletas y compara su seguridad con las actuales",
            risk_level="High"
        )

    def run(self, url):
        base_url = url.rstrip('/')
        findings = []
        versions_to_check = ["api1", "api2", "api3", "api4", "api5", "api6", "api7", "api8", "v1", "v2", "test", "beta"]
        detected_versions = []

        print(f"    {Fore.CYAN}[*]{Style.RESET_ALL} Escaneando versiones y analizando brechas de seguridad...")

        # 1. FASE DE DESCUBRIMIENTO (Lo que ya tenías)
        for version in versions_to_check:
            target = f"{base_url}/{version}/user/login"
            try:
                response = requests.get(target, timeout=2)
                # Si responde algo que no sea 404, la versión existe
                if response.status_code != 404:
                    detected_versions.append({"name": version, "url": target, "headers": response.headers})
                    findings.append({
                        "msg": f"Versión activa detectada: {version}",
                        "url": target,
                        "status": response.status_code
                    })
            except:
                continue

        # 2. FASE DE ANÁLISIS DIFERENCIAL (La parte nueva para el TFG)
        if len(detected_versions) > 1:
            # Tomamos la versión más alta (suponemos que es la actual) como referencia
            latest = detected_versions[-1] 
            
            for old in detected_versions[:-1]:
                # COMPROBACIÓN A: Falta de cabeceras en versión antigua vs actual
                missing_in_old = set(latest['headers'].keys()) - set(old['headers'].keys())
                if missing_in_old:
                    findings.append({
                        "msg": f"RIESGO DE RETROCOMPATIBILIDAD: La versión {old['name']} carece de cabeceras de seguridad presentes en la actual ({latest['name']})",
                        "url": old['url'],
                        "evidence": list(missing_in_old)
                    })

                # COMPROBACIÓN B: Métodos peligrosos en versiones "Zombie"
                try:
                    # Probamos si la versión vieja permite DELETE (común en APIs mal deprovisionalizadas)
                    res_options = requests.options(old['url'], timeout=2)
                    allowed = res_options.headers.get('Allow', '').upper()
                    if "DELETE" in allowed or "PUT" in allowed:
                        findings.append({
                            "msg": f"VULNERABILIDAD CRÍTICA: La versión obsoleta {old['name']} permite métodos sensibles ({allowed})",
                            "url": old['url'],
                            "status": "Insecure"
                        })
                except:
                    continue

        return findings