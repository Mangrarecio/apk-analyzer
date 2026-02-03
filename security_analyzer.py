import re
from typing import List, Dict

class SecurityAnalyzer:
    def __init__(self):
        # Patrones de seguridad a detectar
        self.patterns = {
            'hardcoded_password': {
                'pattern': r'(?i)(password|passwd|pwd|secret|key)\s*[=:]\s*["\'][^"\']{4,}["\']',
                'severity': 'high',
                'description': 'Posible contraseña o secreto hardcodeado'
            },
            'hardcoded_api_key': {
                'pattern': r'(?i)(api[_-]?key|apikey|auth[_-]?token|access[_-]?token)\s*[=:]\s*["\'][^"\']{10,}["\']',
                'severity': 'high',
                'description': 'API Key o token hardcodeado'
            },
            'private_key': {
                'pattern': r'-----BEGIN (RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----',
                'severity': 'high',
                'description': 'Clave privada encontrada en el código'
            },
            'url_http': {
                'pattern': r'http://[^\s<>\"{}|\\^`\[\]]+',
                'severity': 'medium',
                'description': 'URL no segura (HTTP sin SSL)'
            },
            'suspicious_url': {
                'pattern': r'https?://(?:[0-9]{1,3}\.){3}[0-9]{1,3}|https?://[^/\s]*(?:suspicious|malware|phishing|hack)',
                'severity': 'high',
                'description': 'URL IP directa o dominio sospechoso'
            },
            'sql_injection': {
                'pattern': r'(?i)(executeQuery|rawQuery|execSQL|query)\s*\(.*\+.*\)',
                'severity': 'high',
                'description': 'Posible vulnerabilidad de SQL Injection'
            },
            'command_injection': {
                'pattern': r'(?i)(Runtime\.getRuntime\(\)\.exec|ProcessBuilder|exec\s*\().*\+',
                'severity': 'high',
                'description': 'Posible Command Injection'
            },
            'insecure_random': {
                'pattern': r'(?i)new\s+Random\s*\(\s*\)|Math\.random\s*\(\s*\)',
                'severity': 'medium',
                'description': 'Generador de números aleatorios no seguro para criptografía'
            },
            'insecure_cipher': {
                'pattern': r'(?i)(DES|3DES|RC4|RC2|Blowfish)\s*/',
                'severity': 'high',
                'description': 'Algoritmo de cifrado inseguro o obsoleto'
            },
            'ecb_mode': {
                'pattern': r'(?i)AES/ECB/',
                'severity': 'high',
                'description': 'Modo ECB inseguro para cifrado AES'
            },
            'debug_enabled': {
                'pattern': r'(?i)android:debuggable\s*=\s*["\']true["\']',
                'severity': 'medium',
                'description': 'Depuración habilitada en AndroidManifest'
            },
            'backup_enabled': {
                'pattern': r'(?i)android:allowBackup\s*=\s*["\']true["\']',
                'severity': 'medium',
                'description': 'Backup de datos habilitado (posible fuga de información)'
            },
            'exported_component': {
                'pattern': r'(?i)android:exported\s*=\s*["\']true["\']',
                'severity': 'medium',
                'description': 'Componente exportado (potencialmente accesible por otras apps)'
            },
            'webview_javascript': {
                'pattern': r'(?i)setJavaScriptEnabled\s*\(\s*true\s*\)',
                'severity': 'medium',
                'description': 'JavaScript habilitado en WebView (riesgo de XSS)'
            },
            'webview_file_access': {
                'pattern': r'(?i)setAllowFileAccess\s*\(\s*true\s*\)|setAllowFileAccessFromFileURLs\s*\(\s*true\s*\)',
                'severity': 'high',
                'description': 'Acceso a archivos locales habilitado en WebView'
            },
            'clipboard_usage': {
                'pattern': r'(?i)ClipboardManager|getSystemService\s*\(\s*CLIPBOARD_SERVICE\s*\)',
                'severity': 'low',
                'description': 'Uso del portapapeles (posible fuga de datos sensibles)'
            },
            'logging_sensitive': {
                'pattern': r'(?i)(Log\.[vdiew]|System\.out\.print|e\.printStackTrace).*?(password|token|secret|key|credential)',
                'severity': 'high',
                'description': 'Posible registro de información sensible en logs'
            },
            'reflection': {
                'pattern': r'(?i)(Class\.forName|getMethod|getDeclaredMethod|invoke)\s*\(',
                'severity': 'low',
                'description': 'Uso de reflexión (puede dificultar análisis estático)'
            },
            'native_code': {
                'pattern': r'(?i)System\.loadLibrary|Runtime\.loadLibrary',
                'severity': 'low',
                'description': 'Carga de código nativo (difícil de analizar)'
            },
            'dynamic_dex_loading': {
                'pattern': r'(?i)(DexClassLoader|PathClassLoader|InMemoryDexClassLoader)',
                'severity': 'high',
                'description': 'Carga dinámica de código DEX (técnica común en malware)'
            },
            'network_config': {
                'pattern': r'(?i)cleartextTrafficPermitted\s*=\s*["\']true["\']',
                'severity': 'medium',
                'description': 'Tráfico de red sin cifrar permitido'
            },
            'certificate_pinning': {
                'pattern': r'(?i)(X509TrustManager|HostnameVerifier|SSLSocketFactory)',
                'severity': 'medium',
                'description': 'Implementación personalizada de validación SSL (verificar pinning)'
            },
            'intent_redirection': {
                'pattern': r'(?i)getIntent\s*\(\s*\)\s*\.\s*get[^\(]*\s*\(|startActivity\s*\(\s*getIntent',
                'severity': 'high',
                'description': 'Posible Intent Redirection vulnerability'
            },
            'path_traversal': {
                'pattern': r'(?i)getExternalFilesDir|getCacheDir|openFileOutput|openFileInput.*\.{2}',
                'severity': 'medium',
                'description': 'Posible Path Traversal'
            },
            'sticky_broadcast': {
                'pattern': r'(?i)sendStickyBroadcast',
                'severity': 'medium',
                'description': 'Uso de Sticky Broadcast (deprecated, potencial fuga de info)'
            },
            'world_readable': {
                'pattern': r'(?i)MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE',
                'severity': 'high',
                'description': 'Archivo world-readable/writable (accesible por cualquier app)'
            },
            'sms_sending': {
                'pattern': r'(?i)SmsManager|sendTextMessage|sendMultipartTextMessage',
                'severity': 'low',
                'description': 'Envío de SMS (verificar uso legítimo vs. premium SMS fraud)'
            },
            'phone_call': {
                'pattern': r'(?i)ACTION_CALL|tel:.*Intent',
                'severity': 'low',
                'description': 'Realización de llamadas telefónicas'
            },
            'socket_connection': {
                'pattern': r'(?i)new\s+Socket|ServerSocket|SocketFactory',
                'severity': 'low',
                'description': 'Conexión de socket de red directa'
            },
        }
    
    def analyze_content(self, content: str, file_path: str) -> List[Dict]:
        """Analiza el contenido en busca de problemas de seguridad"""
        findings = []
        lines = content.split('\n')
        
        for pattern_name, pattern_info in self.patterns.items():
            # Buscar en todo el contenido primero
            matches = list(re.finditer(pattern_info['pattern'], content))
            
            for match in matches:
                # Encontrar número de línea
                line_num = content[:match.start()].count('\n') + 1
                line_content = lines[line_num - 1] if line_num <= len(lines) else ""
                
                # Verificar contexto para reducir falsos positivos
                if self._verify_context(pattern_name, match.group(), line_content, file_path):
                    findings.append({
                        'type': pattern_name.replace('_', ' ').title(),
                        'severity': pattern_info['severity'],
                        'line': line_num,
                        'match': match.group()[:50] + '...' if len(match.group()) > 50 else match.group(),
                        'description': pattern_info['description'],
                        'context': line_content.strip()[:100]
                    })
        
        # Análisis específico por tipo de archivo
        if 'AndroidManifest.xml' in file_path:
            findings.extend(self._analyze_manifest(content))
        
        return findings
    
    def _verify_context(self, pattern_name: str, match: str, line: str, file_path: str) -> bool:
        """Verifica si el hallazgo es real o falso positivo"""
        # Ignorar comentarios
        if line.strip().startswith('#') or line.strip().startswith('//') or line.strip().startswith('*'):
            return False
        
        # Ignorar ejemplos/documentación
        if 'example' in line.lower() or 'sample' in line.lower() or 'demo' in line.lower():
            return False
        
        # Verificar contraseñas que son obviamente placeholders
        if 'password' in pattern_name:
            placeholder_values = ['password', '123456', 'admin', 'test', 'default', 'changeme']
            matched_value = match.split('=')[-1].strip('"\'') if '=' in match else match
            if matched_value.lower() in placeholder_values:
                return False
        
        return True
    
    def _analyze_manifest(self, content: str) -> List[Dict]:
        """Análisis específico del AndroidManifest.xml"""
        extra_findings = []
        
        # Verificar permisos peligrosos
        dangerous_permissions = [
            (r'android\.permission\.SYSTEM_ALERT_WINDOW', 'medium', 'Permiso para dibujar sobre otras apps'),
            (r'android\.permission\.INSTALL_PACKAGES', 'high', 'Permiso para instalar paquetes'),
            (r'android\.permission\.DELETE_PACKAGES', 'high', 'Permiso para eliminar paquetes'),
            (r'android\.permission\.MOUNT_UNMOUNT_FILESYSTEMS', 'high', 'Permiso para montar sistemas de archivos'),
            (r'android\.permission\.WRITE_SECURE_SETTINGS', 'high', 'Permiso para escribir ajustes seguros'),
            (r'android\.permission\.READ_PHONE_STATE', 'medium', 'Acceso al estado del teléfono (IMEI, etc.)'),
            (r'android\.permission\.READ_CONTACTS', 'medium', 'Acceso a contactos del usuario'),
            (r'android\.permission\.RECORD_AUDIO', 'medium', 'Permiso para grabar audio'),
            (r'android\.permission\.CAMERA', 'medium', 'Acceso a la cámara'),
            (r'android\.permission\.ACCESS_FINE_LOCATION', 'medium', 'Acceso preciso a ubicación GPS'),
            (r'android\.permission\.SEND_SMS', 'high', 'Permiso para enviar SMS'),
            (r'android\.permission\.CALL_PHONE', 'medium', 'Permiso para realizar llamadas'),
            (r'android\.permission\.INTERNET', 'low', 'Acceso a Internet'),
            (r'android\.permission\.READ_EXTERNAL_STORAGE', 'medium', 'Lectura de almacenamiento externo'),
            (r'android\.permission\.WRITE_EXTERNAL_STORAGE', 'medium', 'Escritura en almacenamiento externo'),
        ]
        
        for perm_pattern, severity, description in dangerous_permissions:
            if re.search(perm_pattern, content):
                line_match = re.search(rf'.*{perm_pattern}.*', content)
                line_num = content[:line_match.start()].count('\n') + 1 if line_match else 0
                
                extra_findings.append({
                    'type': 'Permiso Peligroso',
                    'severity': severity,
                    'line': line_num,
                    'match': perm_pattern.replace('\\.', '.'),
                    'description': description
                })
        
        # Verificar intents filters sin protección
        if re.search(r'<intent-filter>.*?<action\s+android:name="android\.intent\.action\.VIEW".*?</intent-filter>', content, re.DOTALL):
            extra_findings.append({
                'type': 'Intent Filter Expuesto',
                'severity': 'medium',
                'line': 0,
                'match': 'intent-filter con action VIEW',
                'description': 'Posible vector de ataque via deep links'
            })
        
        return extra_findings
    
    def get_security_score(self, findings: List[Dict]) -> Dict:
        """Calcula una puntuación de seguridad basada en los hallazgos"""
        score = 100
        breakdown = {
            'high': 0,
            'medium': 0,
            'low': 0
        }
        
        for finding in findings:
            severity = finding['severity']
            breakdown[severity] += 1
            
            if severity == 'high':
                score -= 10
            elif severity == 'medium':
                score -= 5
            else:
                score -= 2
        
        return {
            'score': max(0, score),
            'breakdown': breakdown,
            'risk_level': 'CRÍTICO' if score < 40 else 'ALTO' if score < 60 else 'MEDIO' if score < 80 else 'BAJO'
        }