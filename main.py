import argparse
import sys
from colorama import init, Fore, Style

# Importamos nuestro plugin
from plugins.zombie_hunter import ZombiePlugin
from plugins.scan_headers import SecurityHeadersPlugin
from plugins.scan_sqli import SQLInjectionPlugin
from plugins.scan_bola import BOLAScannerPlugin
from plugins.brute_force import BruteForcePlugin

# Inicializar colorama para resetear colores automáticamente al final de cada print
init(autoreset=True)

def print_banner():
    print(Fore.CYAN + Style.BRIGHT + """
    =============================================
       API SENTINEL FRAMEWORK - TFG 2026
       Pentesting Modular & OWASP Scanner
    =============================================
    """)

def main():
    print_banner()
    
    # 1. Configuración de Argumentos (CLI)
    parser = argparse.ArgumentParser(description="Escáner de vulnerabilidades API")
    parser.add_argument("-u", "--url", required=True, help="URL Objetivo (Ej: http://localhost:8000/vapi/api1/user/1)")
    args = parser.parse_args()

    target_url = args.url
    print(f"[*] Objetivo: {Fore.YELLOW}{target_url}{Style.RESET_ALL}")
    print(f"[*] Iniciando motor de escaneo...\n")

    # 2. Carga Manual de Plugins
    # (Más adelante haremos que esto sea automático)
    active_plugins = [
        ZombiePlugin(),
        SecurityHeadersPlugin(),
        SQLInjectionPlugin(),
        BOLAScannerPlugin(),
        BruteForcePlugin()
    ]

    # 3. Motor de Ejecución
    if not active_plugins:
        print(Fore.RED + "[!] No hay plugins cargados.")
        sys.exit()

    found_any = False

    # ---------------------------------------------------------
    # NUESTRA LLAVE MAESTRA (Obtenida en la fase de Reconocimiento)
    # ---------------------------------------------------------
    api_headers = {
        "Authorization-Token": "cGVudGVzdGVyMjpwYXNzd29yZDEyMw=="
    }

    for plugin in active_plugins:
        try:
            print(f"{Fore.BLUE}[INFO]{Style.RESET_ALL} Ejecutando módulo: {Style.BRIGHT}{plugin.name}...")
            
            # Intentamos ejecutar el plugin pasándole las cabeceras de autenticación
            try:
                results = plugin.run(target_url, headers=api_headers)
            except TypeError:
                # Fallback: Si el plugin es antiguo y no acepta 'headers', lo llamamos normal
                results = plugin.run(target_url)
            
            if results:
                found_any = True
                # Obtenemos el nivel de riesgo (por si algún plugin no lo tiene definido)
                risk = getattr(plugin, 'risk_level', 'Unknown')
                print(f"{Fore.RED}[!] VULNERABILIDAD DETECTADA ({risk}):")
                
                for item in results:
                    status = item.get('status', 'N/A')
                    print(f"    -> {item['msg']} (Status: {status}) en: {item['url']}")
            else:
                print(f"{Fore.GREEN}[OK] Limpio.")
                
        except Exception as e:
            print(f"{Fore.RED}[ERROR] El plugin {plugin.name} falló: {e}")
        
        print("-" * 40) # Separador visual

    # Resumen final
    if found_any:
        print(f"\n{Fore.RED}[!] El escaneo ha finalizado con hallazgos críticos.")
    else:
        print(f"\n{Fore.GREEN}[+] El escaneo ha finalizado sin incidentes.")

if __name__ == "__main__":
    main()