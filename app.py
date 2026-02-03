import streamlit as st
import os
import zipfile
import io
import base64
from pathlib import Path
import tempfile
import shutil

from code_parser import CodeAnalyzer
from security_analyzer import SecurityAnalyzer
from file_utils import FileManager

# Configuración de página
st.set_page_config(
    page_title="APK Code Analyzer",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded"
)

# CSS personalizado - Fondo claro, texto bold
st.markdown("""
<style>
    /* Fondo claro general */
    .stApp {
        background-color: #f8f9fa;
    }
    
    /* Texto bold global */
    body, p, div, span {
        font-weight: 600 !important;
    }
    
    /* Sidebar */
    .css-1d391kg {
        background-color: #ffffff;
    }
    
    /* Headers bold */
    h1, h2, h3, h4, h5, h6 {
        font-weight: 800 !important;
        color: #1a1a2e;
    }
    
    /* Botones estilizados */
    .stButton>button {
        font-weight: 700 !important;
        background-color: #4a90e2;
        color: white;
        border-radius: 8px;
        border: none;
        padding: 10px 20px;
    }
    
    .stButton>button:hover {
        background-color: #357abd;
    }
    
    /* Árbol de archivos */
    .file-tree {
        background-color: white;
        border-radius: 10px;
        padding: 20px;
        border: 2px solid #e0e0e0;
    }
    
    /* Código coloreado */
    .code-block {
        background-color: #ffffff;
        border-radius: 8px;
        border: 1px solid #ddd;
        padding: 15px;
        font-family: 'Courier New', monospace;
        font-weight: 600;
    }
    
    /* Métricas */
    .metric-card {
        background-color: white;
        border-radius: 10px;
        padding: 15px;
        border-left: 4px solid #4a90e2;
        box-shadow: 0 2px 4px rgba(0,0,0,0.1);
    }
    
    /* Alertas de seguridad */
    .security-high {
        background-color: #ffebee;
        border-left: 4px solid #f44336;
        padding: 10px;
        border-radius: 5px;
        margin: 5px 0;
    }
    
    .security-medium {
        background-color: #fff3e0;
        border-left: 4px solid #ff9800;
        padding: 10px;
        border-radius: 5px;
        margin: 5px 0;
    }
    
    .security-low {
        background-color: #e8f5e9;
        border-left: 4px solid #4caf50;
        padding: 10px;
        border-radius: 5px;
        margin: 5px 0;
    }
</style>
""", unsafe_allow_html=True)

class APKAnalyzer:
    def __init__(self):
        self.code_analyzer = CodeAnalyzer()
        self.security_analyzer = SecurityAnalyzer()
        self.file_manager = FileManager()
        self.temp_dir = None
        
    def process_upload(self, uploaded_files):
        """Procesa archivos subidos y crea estructura temporal"""
        if not uploaded_files:
            return None
            
        self.temp_dir = tempfile.mkdtemp()
        
        for uploaded_file in uploaded_files:
            # Crear estructura de directorios
            file_path = os.path.join(self.temp_dir, uploaded_file.name)
            os.makedirs(os.path.dirname(file_path), exist_ok=True)
            
            # Guardar archivo
            with open(file_path, 'wb') as f:
                f.write(uploaded_file.getvalue())
                
        return self.temp_dir
    
    def get_file_tree(self, directory, prefix=""):
        """Genera árbol de archivos visual"""
        tree = []
        try:
            items = sorted(os.listdir(directory))
            for i, item in enumerate(items):
                path = os.path.join(directory, item)
                is_last = i == len(items) - 1
                connector = "└── " if is_last else "├── "
                
                if os.path.isdir(path):
                    tree.append(f"{prefix}{connector}📁 {item}/")
                    extension = "    " if is_last else "│   "
                    tree.extend(self.get_file_tree(path, prefix + extension))
                else:
                    icon = self._get_file_icon(item)
                    tree.append(f"{prefix}{connector}{icon} {item}")
        except:
            pass
        return tree
    
    def _get_file_icon(self, filename):
        """Retorna icono según extensión"""
        ext = filename.lower().split('.')[-1] if '.' in filename else ''
        icons = {
            'smali': '🔧',
            'xml': '📄',
            'json': '📋',
            'txt': '📝',
            'properties': '⚙️',
            'yml': '⚙️',
            'yaml': '⚙️',
            'java': '☕',
            'kt': '🔷',
            'so': '🔌',
            'dex': '🔹',
            'apk': '📦'
        }
        return icons.get(ext, '📄')
    
    def analyze_file(self, file_path):
        """Analiza un archivo específico"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            analysis = {
                'content': content,
                'language': self._detect_language(file_path),
                'lines': len(content.splitlines()),
                'size': os.path.getsize(file_path),
                'colored_html': self.code_analyzer.highlight_code(content, file_path),
                'security_findings': self.security_analyzer.analyze_content(content, file_path)
            }
            return analysis
        except Exception as e:
            return {'error': str(e)}
    
    def _detect_language(self, file_path):
        """Detecta lenguaje de programación"""
        ext = file_path.lower().split('.')[-1] if '.' in file_path else ''
        mapping = {
            'smali': 'Smali (Dalvik Bytecode)',
            'xml': 'XML',
            'json': 'JSON',
            'properties': 'Properties',
            'yml': 'YAML',
            'yaml': 'YAML',
            'java': 'Java',
            'kt': 'Kotlin',
            'txt': 'Texto Plano'
        }
        return mapping.get(ext, 'Desconocido')
    
    def get_download_link(self, content, filename, file_type='txt'):
        """Genera link de descarga"""
        if file_type == 'txt':
            b64 = base64.b64encode(content.encode()).decode()
            return f'<a href="data:file/txt;base64,{b64}" download="{filename}" style="text-decoration:none;"><button style="background-color:#4caf50;color:white;padding:10px 20px;border:none;border-radius:5px;cursor:pointer;font-weight:bold;">⬇️ Descargar TXT</button></a>'
        elif file_type == 'zip':
            b64 = base64.b64encode(content).decode()
            return f'<a href="data:application/zip;base64,{b64}" download="{filename}" style="text-decoration:none;"><button style="background-color:#ff9800;color:white;padding:10px 20px;border:none;border-radius:5px;cursor:pointer;font-weight:bold;">⬇️ Descargar ZIP</button></a>'

def main():
    st.title("🔍 APK Code Analyzer Pro")
    st.markdown("**Análisis forense de aplicaciones Android descompiladas**")
    
    analyzer = APKAnalyzer()
    
    # Sidebar - Upload
    with st.sidebar:
        st.header("📤 Subida de Archivos")
        st.markdown("**Sube carpetas o archivos individuales de la APK descompilada**")
        
        uploaded_files = st.file_uploader(
            "Arrastra archivos o carpetas aquí",
            accept_multiple_files=True,
            type=None,
            help="Puedes subir múltiples archivos y mantener la estructura de carpetas"
        )
        
        if uploaded_files:
            st.success(f"**{len(uploaded_files)} archivos subidos**")
            
            # Procesar archivos
            if st.button("🚀 PROCESAR ARCHIVOS", use_container_width=True):
                with st.spinner("Procesando estructura..."):
                    temp_dir = analyzer.process_upload(uploaded_files)
                    st.session_state['temp_dir'] = temp_dir
                    st.session_state['files_processed'] = True
                    st.rerun()
        
        # Información
        st.markdown("---")
        st.markdown("### 📊 Estadísticas")
        if 'temp_dir' in st.session_state:
            temp_dir = st.session_state['temp_dir']
            if os.path.exists(temp_dir):
                total_files = sum([len(files) for _, _, files in os.walk(temp_dir)])
                total_dirs = sum([len(dirs) for _, dirs, _ in os.walk(temp_dir)])
                
                col1, col2 = st.columns(2)
                with col1:
                    st.metric("Archivos", total_files)
                with col2:
                    st.metric("Carpetas", total_dirs)
    
    # Main content
    if 'temp_dir' not in st.session_state or not os.path.exists(st.session_state['temp_dir']):
        # Pantalla de bienvenida
        col1, col2, col3 = st.columns([1,2,1])
        with col2:
            st.markdown("""
            <div style="text-align:center; padding:50px; background-color:white; border-radius:15px; box-shadow:0 4px 6px rgba(0,0,0,0.1);">
                <h2>🎯 Cómo usar</h2>
                <p style="font-size:16px; color:#666;">
                1. Descompila tu APK en Windows (cambiar extensión .apk a .zip y extraer)<br><br>
                2. Sube las carpetas individuales (smali, res, lib, assets, etc.)<br><br>
                3. Navega por el árbol de archivos<br><br>
                4. Analiza el código con colores por sintaxis<br><br>
                5. Detecta problemas de seguridad automáticamente<br><br>
                6. Descarga el código analizado en TXT o ZIP
                </p>
            </div>
            """, unsafe_allow_html=True)
        return
    
    temp_dir = st.session_state['temp_dir']
    
    # Layout principal
    col_tree, col_content = st.columns([1, 2])
    
    with col_tree:
        st.markdown('<div class="file-tree">', unsafe_allow_html=True)
        st.subheader("🗂️ Explorador de Archivos")
        
        # Navegación de carpetas
        current_path = st.session_state.get('current_path', temp_dir)
        
        # Botón de volver
        if current_path != temp_dir:
            parent = os.path.dirname(current_path)
            if st.button("⬅️ .. (Subir nivel)", key="go_up"):
                st.session_state['current_path'] = parent
                st.rerun()
        
        # Mostrar contenido actual
        try:
            items = os.listdir(current_path)
            items.sort(key=lambda x: (not os.path.isdir(os.path.join(current_path, x)), x.lower()))
            
            for item in items:
                item_path = os.path.join(current_path, item)
                is_dir = os.path.isdir(item_path)
                
                col_icon, col_name = st.columns([0.1, 0.9])
                
                with col_icon:
                    if is_dir:
                        st.markdown("📁")
                    else:
                        st.markdown(analyzer._get_file_icon(item))
                
                with col_name:
                    if is_dir:
                        if st.button(f"**{item}/**", key=f"dir_{item_path}", use_container_width=True):
                            st.session_state['current_path'] = item_path
                            st.rerun()
                    else:
                        if st.button(f"**{item}**", key=f"file_{item_path}", use_container_width=True):
                            st.session_state['selected_file'] = item_path
                            st.rerun()
                            
        except Exception as e:
            st.error(f"Error al leer directorio: {e}")
        
        st.markdown('</div>', unsafe_allow_html=True)
    
    with col_content:
        if 'selected_file' in st.session_state and os.path.exists(st.session_state['selected_file']):
            file_path = st.session_state['selected_file']
            file_name = os.path.basename(file_path)
            
            # Análisis del archivo
            analysis = analyzer.analyze_file(file_path)
            
            if 'error' in analysis:
                st.error(f"Error al analizar: {analysis['error']}")
            else:
                # Header del archivo
                st.subheader(f"📄 {file_name}")
                
                # Métricas
                col1, col2, col3, col4 = st.columns(4)
                with col1:
                    st.markdown(f'<div class="metric-card"><b>Lenguaje:</b><br>{analysis["language"]}</div>', unsafe_allow_html=True)
                with col2:
                    st.markdown(f'<div class="metric-card"><b>Líneas:</b><br>{analysis["lines"]}</div>', unsafe_allow_html=True)
                with col3:
                    size_kb = analysis["size"] / 1024
                    st.markdown(f'<div class="metric-card"><b>Tamaño:</b><br>{size_kb:.2f} KB</div>', unsafe_allow_html=True)
                with col4:
                    findings_count = len(analysis['security_findings'])
                    color = "🔴" if findings_count > 0 else "🟢"
                    st.markdown(f'<div class="metric-card"><b>Alertas:</b><br>{color} {findings_count}</div>', unsafe_allow_html=True)
                
                # Tabs para diferentes vistas
                tab1, tab2, tab3 = st.tabs(["🎨 Código Coloreado", "⚠️ Análisis de Seguridad", "📥 Descargas"])
                
                with tab1:
                    # Código con colores
                    st.markdown('<div class="code-block">', unsafe_allow_html=True)
                    st.markdown(analysis['colored_html'], unsafe_allow_html=True)
                    st.markdown('</div>', unsafe_allow_html=True)
                    
                    # Vista raw opcional
                    if st.checkbox("Ver texto plano sin colores"):
                        st.text_area("Contenido original:", analysis['content'], height=400)
                
                with tab2:
                    st.subheader("🔍 Hallazgos de Seguridad")
                    
                    if analysis['security_findings']:
                        for finding in analysis['security_findings']:
                            severity = finding['severity']
                            css_class = f"security-{severity}"
                            
                            st.markdown(f"""
                            <div class="{css_class}">
                                <b>🔴 {finding['type']}</b> (Severidad: {severity.upper()})<br>
                                <small>Línea {finding['line']}: {finding['match']}</small><br>
                                <i>{finding['description']}</i>
                            </div>
                            """, unsafe_allow_html=True)
                    else:
                        st.success("✅ No se detectaron problemas de seguridad obvios en este archivo")
                    
                    # Estadísticas de seguridad
                    if analysis['security_findings']:
                        st.markdown("---")
                        st.markdown("### 📊 Resumen de Riesgos")
                        high = len([f for f in analysis['security_findings'] if f['severity'] == 'high'])
                        medium = len([f for f in analysis['security_findings'] if f['severity'] == 'medium'])
                        low = len([f for f in analysis['security_findings'] if f['severity'] == 'low'])
                        
                        cols = st.columns(3)
                        cols[0].metric("🔴 Críticos", high)
                        cols[1].metric("🟠 Medios", medium)
                        cols[2].metric("🟢 Bajs", low)
                
                with tab3:
                    st.subheader("📥 Opciones de Descarga")
                    
                    # Preparar contenido para descarga
                    formatted_content = f"""/*
 * APK ANALYZER REPORT
 * Archivo: {file_name}
 * Lenguaje: {analysis['language']}
 * Líneas: {analysis['lines']}
 * Análisis generado: {st.session_state.get('timestamp', 'N/A')}
 */

{analysis['content']}

/*
 * HALLAZGOS DE SEGURIDAD:
 */
"""
                    for finding in analysis['security_findings']:
                        formatted_content += f"\n// [{finding['severity'].upper()}] Línea {finding['line']}: {finding['type']} - {finding['description']}"
                    
                    col_dl1, col_dl2 = st.columns(2)
                    
                    with col_dl1:
                        st.markdown(analyzer.get_download_link(
                            formatted_content, 
                            f"{file_name}_analysis.txt", 
                            'txt'
                        ), unsafe_allow_html=True)
                    
                    with col_dl2:
                        # Crear ZIP con archivo original y análisis
                        zip_buffer = io.BytesIO()
                        with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
                            zf.writestr(f"original_{file_name}", analysis['content'])
                            zf.writestr(f"analysis_{file_name}.txt", formatted_content)
                        
                        st.markdown(analyzer.get_download_link(
                            zip_buffer.getvalue(),
                            f"{file_name}_package.zip",
                            'zip'
                        ), unsafe_allow_html=True)
                    
                    # Descarga de todo el proyecto
                    st.markdown("---")
                    st.subheader("📦 Descargar Proyecto Completo")
                    
                    if st.button("⬇️ Generar ZIP de todo el análisis", use_container_width=True):
                        with st.spinner("Comprimiendo proyecto..."):
                            project_zip = io.BytesIO()
                            with zipfile.ZipFile(project_zip, 'w', zipfile.ZIP_DEFLATED) as zf:
                                for root, dirs, files in os.walk(temp_dir):
                                    for file in files:
                                        file_path_full = os.path.join(root, file)
                                        arcname = os.path.relpath(file_path_full, temp_dir)
                                        zf.write(file_path_full, arcname)
                            
                            st.markdown(analyzer.get_download_link(
                                project_zip.getvalue(),
                                "apk_analysis_complete.zip",
                                'zip'
                            ), unsafe_allow_html=True)
        else:
            # Vista general del proyecto
            st.subheader("📊 Dashboard del Proyecto")
            
            # Estadísticas generales
            total_files = 0
            file_types = {}
            total_lines = 0
            
            for root, dirs, files in os.walk(temp_dir):
                for file in files:
                    total_files += 1
                    ext = file.split('.')[-1] if '.' in file else 'unknown'
                    file_types[ext] = file_types.get(ext, 0) + 1
                    
                    # Contar líneas
                    try:
                        with open(os.path.join(root, file), 'r', encoding='utf-8', errors='ignore') as f:
                            total_lines += len(f.readlines())
                    except:
                        pass
            
            col1, col2, col3 = st.columns(3)
            col1.metric("📁 Total Archivos", total_files)
            col2.metric("📄 Total Líneas", f"{total_lines:,}")
            col3.metric("🔧 Tipos de Archivo", len(file_types))
            
            # Gráfico de tipos de archivo
            if file_types:
                st.markdown("### 📈 Distribución de Archivos")
                chart_data = {"Tipo": list(file_types.keys()), "Cantidad": list(file_types.values())}
                st.bar_chart(chart_data, x="Tipo", y="Cantidad")
            
            # Estructura recomendada
            st.markdown("### 🗺️ Estructura Típica de APK")
            st.markdown("""
            <div style="background-color:white; padding:20px; border-radius:10px; border:2px solid #e0e0e0;">
            <pre style="font-weight:bold; font-size:14px;">
📦 APK Root
├── 📁 smali/          ← Código compilado (clases.dex convertidas)
├── 📁 smali_classes2/ ← Código adicional (multidex)
├── 📁 res/            ← Recursos (layouts, drawables, strings)
├── 📁 assets/         ← Archivos raw (imágenes, fuentes, datos)
├── 📁 lib/            ← Librerías nativas (.so)
├── 📁 kotlin/         ← Metadata de Kotlin
├── 📁 META-INF/       ← Firma y certificados
├── 📄 AndroidManifest.xml ← Configuración de la app
├── 📄 classes.dex     ← Bytecode Dalvik (si no descompilaste)
└── 📄 resources.arsc  ← Recursos compilados
            </pre>
            </div>
            """, unsafe_allow_html=True)

if __name__ == "__main__":
    main()