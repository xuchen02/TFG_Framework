from abc import ABC, abstractmethod

class BasePlugin(ABC):
    """
    Clase base abstracta (Blueprint).
    Todos los plugins de ataque deben heredar de esta clase para asegurar
    que el framework pueda ejecutarlos de manera uniforme (Polimorfismo).
    """
    
    def __init__(self, name, description, risk_level):
        """
        Args:
            name (str): Nombre del ataque (Ej: 'SQL Injection').
            description (str): Breve explicación.
            risk_level (str): 'High', 'Medium', 'Low'.
        """
        self.name = name
        self.description = description
        self.risk_level = risk_level

    @abstractmethod
    def run(self, url):
        """
        Lógica principal del ataque.
        Args:
            url (str): La URL base objetivo (ej: http://localhost:8081).
        Returns:
            list: Lista de diccionarios con hallazgos o lista vacía.
        """
        pass