import os
import shutil
import zipfile
import io
from pathlib import Path
from typing import List, Tuple

class FileManager:
    def __init__(self):
        self.text_extensions = {
            '.smali', '.xml', '.json', '.txt', '.properties', 
            '.yml', '.yaml', '.java', '.kt', '.kts', '.aidl',
            '.gradle', '.pro', '.mk', '.sh', '.cmd', '.bat',
            '.md', '.rst', '.html', '.css', '.js', '.jsp'
        }
        
        self.binary_extensions = {
            '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.webp',
            '.mp3', '.mp4', '.wav', '.ogg', '.so', '.dex',
            '.apk', '.jar', '.class', '.o', '.a', '.obj',
            '.ttf', '.otf', '.woff', '.woff2', '.eot'
        }
    
    def is_text_file(self, file_path: str) -> bool:
        """Determina si un archivo es de texto o binario"""
        ext = Path(file_path).suffix.lower()
        
        if ext in self.text_extensions:
            return True
        if ext in self.binary_extensions:
            return False
        
        # Heurística: leer primeros bytes y buscar null bytes
        try:
            with open(file_path, 'rb') as f:
                chunk = f.read(1024)
                return b'\x00' not in chunk
        except:
            return False
    
    def get_file_info(self, file_path: str) -> dict:
        """Obtiene información detallada del archivo"""
        try:
            stat = os.stat(file_path)
            ext = Path(file_path).suffix.lower()
            
            info = {
                'name': os.path.basename(file_path),
                'path': file_path,
                'size': stat.st_size,
                'size_human': self._human_readable_size(stat.st_size),
                'extension': ext,
                'is_text': self.is_text_file(file_path),
                'modified': stat.st_mtime
            }
            
            # Si es texto, contar líneas
            if info['is_text']:
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                        info['lines'] = len(content.splitlines())
                        info['words'] = len(content.split())
                except:
                    info['lines'] = 0
                    info['words'] = 0
            
            return info
        except Exception as e:
            return {'error': str(e)}
    
    def _human_readable_size(self, size_bytes: int) -> str:
        """Convierte bytes a formato legible"""
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size_bytes < 1024.0:
                return f"{size_bytes:.2f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:.2f} TB"
    
    def find_files_by_type(self, directory: str, extensions: List[str]) -> List[str]:
        """Busca archivos por extensión"""
        matches = []
        for root, dirs, files in os.walk(directory):
            for file in files:
                if any(file.lower().endswith(ext) for ext in extensions):
                    matches.append(os.path.join(root, file))
        return matches
    
    def find_sensitive_files(self, directory: str) -> List[Tuple[str, str]]:
        """Busca archivos potencialmente sensibles"""
        sensitive_patterns = {
            'key': ['.jks', '.keystore', '.pem', '.key'],
            'config': ['config', 'secret', 'credential', 'password', 'token'],
            'backup': ['.bak', '.backup', '.old', '.orig'],
            'log': ['.log']
        }
        
        findings = []
        
        for root, dirs, files in os.walk(directory):
            for file in files:
                file_lower = file.lower()
                file_path = os.path.join(root, file)
                
                # Extensiones sensibles
                for category, exts in sensitive_patterns.items():
                    if any(file_lower.endswith(ext) for ext in exts):
                        findings.append((file_path, category))
                        break
                
                # Nombres sensibles
                for category, patterns in sensitive_patterns.items():
                    if category != 'key':  # Ya procesado arriba
                        if any(pattern in file_lower for pattern in patterns):
                            findings.append((file_path, category))
        
        return findings
    
    def create_summary_report(self, directory: str) -> str:
        """Genera un reporte de resumen del proyecto"""
        report = []
        report.append("=" * 60)
        report.append("APK ANALYZER - REPORTE DE ESTRUCTURA")
        report.append("=" * 60)
        report.append("")
        
        total_files = 0
        total_dirs = 0
        file_types = {}
        total_size = 0
        
        for root, dirs, files in os.walk(directory):
            total_dirs += len(dirs)
            
            for file in files:
                total_files += 1
                file_path = os.path.join(root, file)
                
                try:
                    size = os.path.getsize(file_path)
                    total_size += size
                    
                    ext = Path(file).suffix.lower() or 'sin_extension'
                    if ext not in file_types:
                        file_types[ext] = {'count': 0, 'size': 0}
                    file_types[ext]['count'] += 1
                    file_types[ext]['size'] += size
                except:
                    pass
        
        report.append(f"Total de carpetas: {total_dirs}")
        report.append(f"Total de archivos: {total_files}")
        report.append(f"Tamaño total: {self._human_readable_size(total_size)}")
        report.append("")
        
        report.append("DISTRIBUCIÓN POR TIPO:")
        report.append("-" * 40)
        
        sorted_types = sorted(file_types.items(), key=lambda x: x[1]['count'], reverse=True)
        for ext, info in sorted_types[:15]:  # Top 15
            report.append(f"{ext:15} {info['count']:5} archivos ({self._human_readable_size(info['size'])})")
        
        report.append("")
        report.append("ARCHIVOS DE CÓDIGO PRINCIPALES:")
        report.append("-" * 40)
        
        # Buscar archivos smali
        smali_files = self.find_files_by_type(directory, ['.smali'])
        report.append(f"Archivos Smali: {len(smali_files)}")
        
        # Buscar archivos XML
        xml_files = self.find_files_by_type(directory, ['.xml'])
        report.append(f"Archivos XML: {len(xml_files)}")
        
        # Archivos sensibles
        sensitive = self.find_sensitive_files(directory)
        if sensitive:
            report.append("")
            report.append("⚠️  ARCHIVOS POTENCIALMENTE SENSIBLES:")
            report.append("-" * 40)
            for file_path, category in sensitive[:20]:  # Limitar a 20
                rel_path = os.path.relpath(file_path, directory)
                report.append(f"[{category.upper()}] {rel_path}")
        
        report.append("")
        report.append("=" * 60)
        
        return '\n'.join(report)
    
    def cleanup_temp(self, temp_dir: str):
        """Limpia directorio temporal"""
        try:
            if os.path.exists(temp_dir):
                shutil.rmtree(temp_dir)
        except:
            pass