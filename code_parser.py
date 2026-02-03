import re
import html

class CodeAnalyzer:
    def __init__(self):
        self.patterns = {
            'smali': {
                'keywords': r'\b(class|super|source|method|field|local|param|return|goto|if|else|for|while|switch|case|default|catch|try|end|prologue|line|annotation)\b',
                'instructions': r'\b(iget|iput|sget|sput|invoke|move|const|new|check|cast|instance|array|monitor|throw|return|goto|if|sparse|packed)\w*\b',
                'types': r'[A-Z][a-zA-Z0-9_]*(/[A-Z][a-zA-Z0-9_]*)*',
                'strings': r'"[^"]*"',
                'comments': r'#.*$',
                'numbers': r'\b\d+\b',
                'registers': r'\b[vp]\d+\b',
            },
            'xml': {
                'tags': r'</?[a-zA-Z][a-zA-Z0-9]*',
                'attributes': r'\s[a-zA-Z][a-zA-Z0-9-]*=',
                'strings': r'"[^"]*"',
                'comments': r'<!--.*?-->',
                'numbers': r'\b\d+\b',
            },
            'json': {
                'keys': r'"[^"]*"\s*:',
                'strings': r'"[^"]*"',
                'numbers': r'\b-?\d+\.?\d*\b',
                'booleans': r'\b(true|false|null)\b',
                'brackets': r'[\{\}\[\]]',
            },
            'java': {
                'keywords': r'\b(abstract|assert|boolean|break|byte|case|catch|char|class|const|continue|default|do|double|else|enum|extends|final|finally|float|for|goto|if|implements|import|instanceof|int|interface|long|native|new|package|private|protected|public|return|short|static|strictfp|super|switch|synchronized|this|throw|throws|transient|try|void|volatile|while)\b',
                'annotations': r'@[A-Za-z_][A-Za-z0-9_]*',
                'strings': r'"[^"]*"',
                'chars': r"'[^']*'",
                'comments': r'(//.*$|/\*.*?\*/)',
                'numbers': r'\b\d+\b',
                'types': r'\b(String|Integer|Boolean|Long|Double|Float|Object|List|Map|Set|ArrayList|HashMap)\b',
            },
            'kotlin': {
                'keywords': r'\b(abstract|actual|annotation|as|as|break|by|catch|class|companion|const|constructor|continue|crossinline|data|delegate|do|dynamic|else|enum|expect|external|field|file|final|finally|for|fun|get|if|import|in|infix|init|inline|inner|interface|internal|is|it|lateinit|noinline|null|object|open|operator|out|override|package|param|private|property|protected|public|receiver|reified|return|sealed|set|setparam|super|suspend|tailrec|this|throw|try|typealias|val|var|vararg|when|where|while)\b',
                'strings': r'"[^"]*"',
                'comments': r'(//.*$|/\*.*?\*/)',
                'numbers': r'\b\d+\b',
            },
            'properties': {
                'keys': r'^[a-zA-Z][a-zA-Z0-9_.-]*',
                'values': r'=.*$',
                'comments': r'^[#!].*$',
            }
        }
        
        # Paleta de colores - Alta visibilidad, fondo claro
        self.colors = {
            'keyword': '#d32f2f',      # Rojo oscuro
            'instruction': '#1976d2',    # Azul
            'type': '#7b1fa2',         # Púrpura
            'string': '#388e3c',       # Verde
            'comment': '#757575',      # Gris
            'number': '#f57c00',       # Naranja
            'register': '#00796b',      # Teal
            'attribute': '#e64a19',    # Naranja oscuro
            'tag': '#303f9f',          # Indigo
            'annotation': '#795548',   # Marrón
            'boolean': '#00838f',      # Cyan oscuro
            'bracket': '#5d4037',      # Marrón oscuro
            'default': '#212121',      # Casi negro
            'background': '#ffffff',   # Blanco
        }
    
    def highlight_code(self, content, file_path):
        """Aplica coloreado sintáctico al código"""
        if not content:
            return ""
        
        # Detectar tipo de archivo
        language = self._detect_language_type(file_path)
        
        # Escapar HTML primero
        content = html.escape(content)
        
        # Aplicar coloreado según lenguaje
        if language == 'smali':
            return self._highlight_smali(content)
        elif language == 'xml':
            return self._highlight_xml(content)
        elif language == 'json':
            return self._highlight_json(content)
        elif language == 'java':
            return self._highlight_java(content)
        elif language == 'kotlin':
            return self._highlight_kotlin(content)
        elif language == 'properties':
            return self._highlight_properties(content)
        else:
            return self._highlight_generic(content)
    
    def _detect_language_type(self, file_path):
        """Detecta el tipo de lenguaje basado en extensión y contenido"""
        path_lower = file_path.lower()
        
        if '.smali' in path_lower:
            return 'smali'
        elif path_lower.endswith('.xml'):
            return 'xml'
        elif path_lower.endswith('.json'):
            return 'json'
        elif path_lower.endswith('.java'):
            return 'java'
        elif path_lower.endswith('.kt') or path_lower.endswith('.kts'):
            return 'kotlin'
        elif path_lower.endswith('.properties'):
            return 'properties'
        elif 'smali' in path_lower:
            return 'smali'
        else:
            return 'generic'
    
    def _highlight_smali(self, content):
        """Coloreado específico para Smali"""
        lines = content.split('\n')
        result = []
        
        for line in lines:
            original = line
            colored = line
            
            # Comentarios (procesar primero para no colorear dentro)
            if '#' in line:
                comment_match = re.search(self.patterns['smali']['comments'], line)
                if comment_match:
                    comment_text = comment_match.group()
                    colored = colored.replace(comment_text, f'<span style="color:{self.colors["comment"]};font-style:italic;">{comment_text}</span>')
                    line = line[:comment_match.start()]
            
            # Keywords
            for match in re.finditer(self.patterns['smali']['keywords'], line):
                word = match.group()
                colored = colored.replace(word, f'<span style="color:{self.colors["keyword"]};font-weight:bold;">{word}</span>', 1)
            
            # Instrucciones
            for match in re.finditer(self.patterns['smali']['instructions'], line):
                word = match.group()
                if word not in ['class', 'super', 'source']:  # Evitar duplicados
                    colored = colored.replace(word, f'<span style="color:{self.colors["instruction"]};font-weight:bold;">{word}</span>', 1)
            
            # Tipos (L...;)
            for match in re.finditer(r'L[a-zA-Z_$][a-zA-Z0-9_$/]*;', line):
                type_str = match.group()
                colored = colored.replace(type_str, f'<span style="color:{self.colors["type"]};">{type_str}</span>', 1)
            
            # Strings
            for match in re.finditer(self.patterns['smali']['strings'], line):
                string = match.group()
                colored = colored.replace(string, f'<span style="color:{self.colors["string"]};background-color:#f1f8e9;">{string}</span>', 1)
            
            # Números
            for match in re.finditer(self.patterns['smali']['numbers'], line):
                num = match.group()
                colored = colored.replace(num, f'<span style="color:{self.colors["number"]};font-weight:bold;">{num}</span>', 1)
            
            # Registros (v0, p1, etc.)
            for match in re.finditer(self.patterns['smali']['registers'], line):
                reg = match.group()
                colored = colored.replace(reg, f'<span style="color:{self.colors["register"]};font-weight:bold;">{reg}</span>', 1)
            
            result.append(colored)
        
        return '<br>'.join(result)
    
    def _highlight_xml(self, content):
        """Coloreado para XML"""
        lines = content.split('\n')
        result = []
        
        for line in lines:
            colored = line
            
            # Comentarios
            for match in re.finditer(self.patterns['xml']['comments'], line, re.DOTALL):
                comment = match.group()
                colored = colored.replace(comment, f'<span style="color:{self.colors["comment"]};font-style:italic;">{html.escape(comment)}</span>')
            
            # Tags
            for match in re.finditer(self.patterns['xml']['tags'], line):
                tag = match.group()
                colored = colored.replace(tag, f'<span style="color:{self.colors["tag"]};font-weight:bold;">{tag}</span>', 1)
            
            # Atributos
            for match in re.finditer(self.patterns['xml']['attributes'], line):
                attr = match.group()
                colored = colored.replace(attr, f'<span style="color:{self.colors["attribute"]};font-weight:bold;">{attr}</span>', 1)
            
            # Strings
            for match in re.finditer(self.patterns['xml']['strings'], line):
                string = match.group()
                colored = colored.replace(string, f'<span style="color:{self.colors["string"]};background-color:#f1f8e9;">{string}</span>', 1)
            
            result.append(colored)
        
        return '<br>'.join(result)
    
    def _highlight_json(self, content):
        """Coloreado para JSON"""
        lines = content.split('\n')
        result = []
        
        for line in lines:
            colored = line
            
            # Keys
            for match in re.finditer(self.patterns['json']['keys'], line):
                key = match.group()
                colored = colored.replace(key, f'<span style="color:{self.colors["attribute"]};font-weight:bold;">{key}</span>', 1)
            
            # Strings (valores)
            for match in re.finditer(self.patterns['json']['strings'], line):
                string = match.group()
                # Verificar que no sea key ya coloreada
                if ':' not in line[:line.find(string)] or line.find(string) > line.find(':'):
                    colored = colored.replace(string, f'<span style="color:{self.colors["string"]};">{string}</span>', 1)
            
            # Números
            for match in re.finditer(self.patterns['json']['numbers'], line):
                num = match.group()
                colored = colored.replace(num, f'<span style="color:{self.colors["number"]};font-weight:bold;">{num}</span>', 1)
            
            # Booleans
            for match in re.finditer(self.patterns['json']['booleans'], line):
                bool_val = match.group()
                colored = colored.replace(bool_val, f'<span style="color:{self.colors["boolean"]};font-weight:bold;">{bool_val}</span>', 1)
            
            # Brackets
            for match in re.finditer(self.patterns['json']['brackets'], line):
                bracket = match.group()
                colored = colored.replace(bracket, f'<span style="color:{self.colors["bracket"]};font-weight:bold;">{bracket}</span>', 1)
            
            result.append(colored)
        
        return '<br>'.join(result)
    
    def _highlight_java(self, content):
        """Coloreado para Java"""
        lines = content.split('\n')
        result = []
        
        for line in lines:
            colored = line
            
            # Comentarios
            for match in re.finditer(self.patterns['java']['comments'], line):
                comment = match.group()
                colored = colored.replace(comment, f'<span style="color:{self.colors["comment"]};font-style:italic;">{comment}</span>')
            
            # Annotations
            for match in re.finditer(self.patterns['java']['annotations'], line):
                ann = match.group()
                colored = colored.replace(ann, f'<span style="color:{self.colors["annotation"]};font-weight:bold;">{ann}</span>', 1)
            
            # Keywords
            for match in re.finditer(self.patterns['java']['keywords'], line):
                word = match.group()
                colored = colored.replace(word, f'<span style="color:{self.colors["keyword"]};font-weight:bold;">{word}</span>', 1)
            
            # Types
            for match in re.finditer(self.patterns['java']['types'], line):
                type_name = match.group()
                colored = colored.replace(type_name, f'<span style="color:{self.colors["type"]};">{type_name}</span>', 1)
            
            # Strings
            for match in re.finditer(self.patterns['java']['strings'], line):
                string = match.group()
                colored = colored.replace(string, f'<span style="color:{self.colors["string"]};background-color:#f1f8e9;">{string}</span>', 1)
            
            # Chars
            for match in re.finditer(self.patterns['java']['chars'], line):
                char = match.group()
                colored = colored.replace(char, f'<span style="color:{self.colors["string"]};">{char}</span>', 1)
            
            # Números
            for match in re.finditer(self.patterns['java']['numbers'], line):
                num = match.group()
                colored = colored.replace(num, f'<span style="color:{self.colors["number"]};font-weight:bold;">{num}</span>', 1)
            
            result.append(colored)
        
        return '<br>'.join(result)
    
    def _highlight_kotlin(self, content):
        """Coloreado para Kotlin"""
        lines = content.split('\n')
        result = []
        
        for line in lines:
            colored = line
            
            # Comentarios
            for match in re.finditer(self.patterns['kotlin']['comments'], line):
                comment = match.group()
                colored = colored.replace(comment, f'<span style="color:{self.colors["comment"]};font-style:italic;">{comment}</span>')
            
            # Keywords
            for match in re.finditer(self.patterns['kotlin']['keywords'], line):
                word = match.group()
                colored = colored.replace(word, f'<span style="color:{self.colors["keyword"]};font-weight:bold;">{word}</span>', 1)
            
            # Strings
            for match in re.finditer(self.patterns['kotlin']['strings'], line):
                string = match.group()
                colored = colored.replace(string, f'<span style="color:{self.colors["string"]};background-color:#f1f8e9;">{string}</span>', 1)
            
            # Números
            for match in re.finditer(self.patterns['kotlin']['numbers'], line):
                num = match.group()
                colored = colored.replace(num, f'<span style="color:{self.colors["number"]};font-weight:bold;">{num}</span>', 1)
            
            result.append(colored)
        
        return '<br>'.join(result)
    
    def _highlight_properties(self, content):
        """Coloreado para archivos properties"""
        lines = content.split('\n')
        result = []
        
        for line in lines:
            colored = line
            
            # Comentarios
            if line.strip().startswith('#') or line.strip().startswith('!'):
                colored = f'<span style="color:{self.colors["comment"]};font-style:italic;">{line}</span>'
            else:
                # Keys
                for match in re.finditer(self.patterns['properties']['keys'], line):
                    key = match.group()
                    colored = colored.replace(key, f'<span style="color:{self.colors["attribute"]};font-weight:bold;">{key}</span>', 1)
                
                # Values
                if '=' in line:
                    value_part = line[line.find('='):]
                    colored = colored.replace(value_part, f'<span style="color:{self.colors["string"]};">{value_part}</span>', 1)
            
            result.append(colored)
        
        return '<br>'.join(result)
    
    def _highlight_generic(self, content):
        """Coloreado genérico para otros archivos"""
        lines = content.split('\n')
        result = []
        
        for line in lines:
            colored = line
            
            # Intentar detectar strings
            for match in re.finditer(r'"[^"]*"', line):
                string = match.group()
                colored = colored.replace(string, f'<span style="color:{self.colors["string"]};">{string}</span>', 1)
            
            # URLs
            url_pattern = r'https?://[^\s<>\"{}|\\^`\[\]]+'
            for match in re.finditer(url_pattern, line):
                url = match.group()
                colored = colored.replace(url, f'<span style="color:{self.colors["instruction"]};text-decoration:underline;">{url}</span>', 1)
            
            # IPs
            ip_pattern = r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'
            for match in re.finditer(ip_pattern, line):
                ip = match.group()
                colored = colored.replace(ip, f'<span style="color:{self.colors["number"]};font-weight:bold;">{ip}</span>', 1)
            
            result.append(colored)
        
        return '<br>'.join(result)
    
    def extract_classes_methods(self, content, file_path):
        """Extrae clases y métodos para resumen estructural"""
        results = {
            'classes': [],
            'methods': [],
            'fields': []
        }
        
        if 'smali' in file_path.lower():
            # Extraer clase
            class_match = re.search(r'\.class\s+.*\s+L([^;]+);', content)
            if class_match:
                results['classes'].append(class_match.group(1).replace('/', '.'))
            
            # Extraer métodos
            for match in re.finditer(r'\.method\s+([^\(]+)\s*\(', content):
                results['methods'].append(match.group(1))
            
            # Extraer campos
            for match in re.finditer(r'\.field\s+([^\:]+)', content):
                results['fields'].append(match.group(1))
        
        elif file_path.endswith('.java'):
            # Clases Java
            for match in re.finditer(r'(?:public|private|protected)?\s*(?:abstract|final)?\s*class\s+(\w+)', content):
                results['classes'].append(match.group(1))
            
            # Métodos Java
            for match in re.finditer(r'(?:public|private|protected)\s+(?:static\s+)?(?:final\s+)?[\w<>\[\]]+\s+(\w+)\s*\(', content):
                results['methods'].append(match.group(1))
        
        return results