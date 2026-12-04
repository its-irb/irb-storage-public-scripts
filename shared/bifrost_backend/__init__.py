"""Backend compartido de BIFROST (common/, mount/ y transfer/).

Ninguna petición HTTPS desactiva la verificación del certificado, así que aquí ya no se silencian los avisos de
urllib3 (InsecureRequestWarning): si volviera a aparecer uno, es que alguien ha puesto `verify=False`.
"""
