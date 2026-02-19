import argparse
import sys
from colorama import init, Fore, Style

# Importamos nuestro plugin
from plugins.zombie_hunter import ZombiePlugin
from plugins.scan_headers import SecurityHeadersPlugin

# Inicializar colorama para resetear colores automáticamente al final de cada print
init(autoreset=True)

def print_banner():
    print(Fore.CYAN + Style.BRIGHT + """
    =============================================
       API SENTINEL FRAMEWORK - TFG 2025
       Pentesting Modular & OWASP Scanner
    =============================================
    """)

def main():
    print_banner()
    
    # 1. Configuración de Argumentos (CLI)
    parser = argparse.ArgumentParser(description="Escáner de vulnerabilidades API")
    parser.add_argument("-u", "--url", required=True, help="URL Objetivo (Ej: http://localhost:8081)")
    args = parser.parse_args()

    target_url = args.url
    print(f"[*] Objetivo: {Fore.YELLOW}{target_url}{Style.RESET_ALL}")
    print(f"[*] Iniciando motor de escaneo...\n")

    # 2. Carga Manual de Plugins
    # (Más adelante haremos que esto sea automático)
    active_plugins = [
        ZombiePlugin(),
        SecurityHeadersPlugin()
    ]

    # 3. Motor de Ejecución
    if not active_plugins:
        print(Fore.RED + "[!] No hay plugins cargados.")
        sys.exit()

    found_any = False

    for plugin in active_plugins:
        try:
            print(f"{Fore.BLUE}[INFO]{Style.RESET_ALL} Ejecutando módulo: {Style.BRIGHT}{plugin.name}...")
            
            results = plugin.run(target_url)
            
            if results:
                found_any = True
                print(f"{Fore.RED}[!] VULNERABILIDAD DETECTADA ({plugin.risk_level}):")
                for item in results:
                    print(f"    -> {item['msg']} (Status: {item['status']}) en: {item['url']}")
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