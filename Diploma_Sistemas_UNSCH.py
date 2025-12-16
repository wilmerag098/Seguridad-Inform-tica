

import rsa
import qrcode
import os
import io
import tempfile
import argparse
import json
from datetime import datetime
from pathlib import Path
from typing import Optional, Tuple, Dict, Any
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import letter
from reportlab.lib.utils import ImageReader
from pypdf import PdfReader, PdfWriter
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
from PIL import Image, ImageTk, ImageOps, UnidentifiedImageError
from pyzbar.pyzbar import decode, ZBarSymbol
import threading
import webbrowser
import hashlib
import traceback

# ============================================================================
# MÓDULO PRINCIPAL: ESTAMPADOR DE DIPLOMAS
# ============================================================================

class EstampadorDiplomas:
    """Clase principal para gestionar la creación de diplomas con QR firmados"""
    
    def __init__(self, directorio_claves: str = "."):
        """
        Inicializa el estampador de diplomas.
        
        Args:
            directorio_claves: Directorio donde se almacenarán las claves RSA
        """
        self.directorio_claves = Path(directorio_claves)
        self.directorio_claves.mkdir(parents=True, exist_ok=True)
    
    def generar_claves(self, tamaño_clave: int = 2048) -> Tuple[rsa.PublicKey, rsa.PrivateKey]:
        """
        Genera un nuevo par de claves RSA.
        
        Args:
            tamaño_clave: Tamaño de la clave en bits (por defecto 2048)
            
        Returns:
            Tupla con la clave pública y privada
        """
        print("Generando nuevas claves RSA...")
        return rsa.newkeys(tamaño_clave)
    
    def cargar_claves(self, directorio_claves: str = None) -> Tuple[rsa.PrivateKey, Optional[rsa.PublicKey]]:
        """
        Carga las claves desde archivos o genera nuevas si no existen.
        
        Args:
            directorio_claves: Directorio personalizado para cargar claves
            
        Returns:
            Tupla con la clave privada y (opcionalmente) pública
        """
        if directorio_claves:
            self.directorio_claves = Path(directorio_claves)
            self.directorio_claves.mkdir(parents=True, exist_ok=True)
        
        ruta_privada = self.directorio_claves / "clave_privada.pem"
        ruta_publica = self.directorio_claves / "clave_publica.pem"
        
        if not ruta_privada.exists():
            print("No se encontraron claves existentes. Generando nuevas...")
            pub, priv = self.generar_claves()
            
            # Guardar claves
            with open(ruta_privada, "wb") as f:
                f.write(priv.save_pkcs1())
            with open(ruta_publica, "wb") as f:
                f.write(pub.save_pkcs1())
            
            return priv, pub
        else:
            # Cargar claves existentes
            with open(ruta_privada, "rb") as f:
                priv = rsa.PrivateKey.load_pkcs1(f.read())
            
            pub = None
            if ruta_publica.exists():
                with open(ruta_publica, "rb") as f:
                    pub = rsa.PublicKey.load_pkcs1(f.read())
            
            return priv, pub
    
    def crear_datos_firmados(
        self, 
        nombre_alumno: str, 
        curso: str, 
        nota: str,
        fecha: Optional[str] = None,
        datos_extra: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Crea y firma los datos del diploma.
        
        Args:
            nombre_alumno: Nombre completo del alumno
            curso: Nombre del curso
            nota: Calificación obtenida
            fecha: Fecha de emisión (si es None, usa la fecha actual)
            datos_extra: Datos adicionales para incluir en el diploma
            
        Returns:
            Diccionario con los datos y firma
        """
        if fecha is None:
            fecha = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        # Crear estructura de datos
        datos = {
            "alumno": nombre_alumno,
            "curso": curso,
            "nota": nota,
            "fecha_emision": fecha,
            "tipo_documento": "diploma",
            "version": "1.0"
        }
        
        # Agregar datos extra si existen
        if datos_extra:
            datos.update(datos_extra)
        
        # Convertir a string para firma
        datos_str = json.dumps(datos, sort_keys=True)
        
        return {
            "datos": datos,
            "datos_str": datos_str
        }
    
    def generar_qr_firmado(
        self, 
        datos: Dict[str, Any], 
        clave_privada: rsa.PrivateKey,
        tamaño_qr: int = 10,
        borde_qr: int = 4
    ) -> io.BytesIO:
        """
        Genera un código QR con los datos firmados.
        
        Args:
            datos: Diccionario con los datos del diploma
            clave_privada: Clave privada para firmar
            tamaño_qr: Tamaño del QR (1-40)
            borde_qr: Tamaño del borde del QR
            
        Returns:
            BytesIO con la imagen del QR
        """
        # Firmar los datos
        firma = rsa.sign(datos["datos_str"].encode('utf-8'), clave_privada, 'SHA-256')
        
        # Crear contenido para el QR
        contenido_qr = {
            "datos": datos["datos"],
            "firma": firma.hex(),
            "hash_algoritmo": "SHA-256"
        }
        
        # Convertir a JSON para el QR
        contenido_qr_str = json.dumps(contenido_qr)
        
        # Generar QR
        qr = qrcode.QRCode(
            version=1,
            error_correction=qrcode.constants.ERROR_CORRECT_H,
            box_size=tamaño_qr,
            border=borde_qr,
        )
        qr.add_data(contenido_qr_str)
        qr.make(fit=True)
        
        # Crear imagen del QR en memoria
        qr_img = qr.make_image(fill_color="#2c3e50", back_color="#ecf0f1")
        
        # Convertir a BytesIO
        img_bytes = io.BytesIO()
        qr_img.save(img_bytes, format='PNG')
        img_bytes.seek(0)
        
        return img_bytes
    
    def guardar_qr_por_separado(self, qr_bytes: io.BytesIO, nombre_base: str, directorio_salida: str = None) -> Optional[str]:
        """
        Guarda la imagen QR en un archivo PNG separado.
        
        Args:
            qr_bytes: BytesIO con la imagen QR
            nombre_base: Nombre base para el archivo
            directorio_salida: Directorio donde guardar la imagen QR
            
        Returns:
            Ruta del archivo guardado o None si hay error
        """
        try:
            if directorio_salida is None:
                directorio_salida = "."
            
            dir_salida = Path(directorio_salida)
            dir_salida.mkdir(parents=True, exist_ok=True)
            
            # Generar nombre de archivo seguro
            nombre_seguro = "".join(c if c.isalnum() or c in " _-" else "_" for c in nombre_base)
            nombre_archivo = f"QR_{nombre_seguro}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.png"
            ruta_completa = dir_salida / nombre_archivo
            
            # Guardar imagen
            with open(ruta_completa, "wb") as f:
                f.write(qr_bytes.getvalue())
            
            return str(ruta_completa)
        except Exception as e:
            print(f"❌ ERROR al guardar QR: {e}")
            return None
    
    def estampar_diploma(
        self,
        ruta_plantilla: str,
        nombre_alumno: str,
        curso: str,
        nota: str,
        posicion_qr: Tuple[float, float] = (450, 50),
        tamaño_qr: Tuple[float, float] = (100, 100),
        datos_extra: Optional[Dict[str, Any]] = None,
        directorio_salida: str = ".",
        guardar_qr_separado: bool = False,
        directorio_qr: str = None
    ) -> Optional[Tuple[str, Optional[str]]]:
        """
        Estampa un diploma con un QR firmado.
        
        Args:
            ruta_plantilla: Ruta al archivo PDF plantilla
            nombre_alumno: Nombre completo del alumno
            curso: Nombre del curso
            nota: Calificación obtenida
            posicion_qr: Posición (x, y) del QR en puntos
            tamaño_qr: Tamaño (ancho, alto) del QR en puntos
            datos_extra: Datos adicionales para incluir
            directorio_salida: Directorio donde guardar el diploma
            guardar_qr_separado: Si es True, guarda el QR como archivo separado
            directorio_qr: Directorio donde guardar el QR separado
            
        Returns:
            Tupla con (ruta_diploma, ruta_qr) o (None, None) si hay error
        """
        # Validar archivo de plantilla
        if not os.path.exists(ruta_plantilla):
            print(f"❌ ERROR: No se encontró el archivo '{ruta_plantilla}'")
            return None, None
        
        # Cargar claves
        try:
            clave_privada, _ = self.cargar_claves()
        except Exception as e:
            print(f"❌ ERROR al cargar claves: {e}")
            return None, None
        
        # Crear directorio de salida
        dir_salida = Path(directorio_salida)
        dir_salida.mkdir(parents=True, exist_ok=True)
        
        # Crear datos firmados
        datos = self.crear_datos_firmados(nombre_alumno, curso, nota, datos_extra=datos_extra)
        
        # Generar QR en memoria
        try:
            qr_bytes = self.generar_qr_firmado(datos, clave_privada)
            ruta_qr = None
            
            # Guardar QR por separado si se solicita
            if guardar_qr_separado:
                ruta_qr = self.guardar_qr_por_separado(
                    qr_bytes, 
                    nombre_alumno,
                    directorio_qr if directorio_qr else directorio_salida
                )
                if ruta_qr:
                    print(f"✅ QR guardado por separado: {ruta_qr}")
                else:
                    print("⚠️ No se pudo guardar QR por separado")
            
            # Resetear el cursor para reutilizar los bytes
            qr_bytes.seek(0)
                    
        except Exception as e:
            print(f"❌ ERROR al generar QR: {e}")
            return None, None
        
        # Crear PDF temporal con el QR
        packet = io.BytesIO()
        can = canvas.Canvas(packet, pagesize=letter)
        can.drawImage(ImageReader(qr_bytes), 
                     x=posicion_qr[0], 
                     y=posicion_qr[1], 
                     width=tamaño_qr[0], 
                     height=tamaño_qr[1])
        can.save()
        packet.seek(0)
        
        # Fusionar PDFs
        try:
            # Leer plantilla
            plantilla_pdf = PdfReader(ruta_plantilla)
            
            # Verificar que la plantilla tenga páginas
            if len(plantilla_pdf.pages) == 0:
                print("❌ ERROR: La plantilla PDF está vacía")
                return None, None
            
            # Leer PDF con QR
            qr_pdf = PdfReader(packet)
            
            # Crear escritor PDF
            output = PdfWriter()
            
            # Fusionar páginas
            for pagina_num, pagina in enumerate(plantilla_pdf.pages):
                if pagina_num == 0:
                    # En la primera página, agregar el QR
                    pagina.merge_page(qr_pdf.pages[0])
                output.add_page(pagina)
            
            # Generar nombre de archivo seguro
            nombre_seguro = "".join(c if c.isalnum() or c in " _-" else "_" for c in nombre_alumno)
            nombre_archivo = f"Diploma_{nombre_seguro}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
            ruta_completa = dir_salida / nombre_archivo
            
            # Guardar PDF
            with open(ruta_completa, "wb") as f:
                output.write(f)
            
            print(f"✅ Diploma generado exitosamente: {ruta_completa}")
            print(f"   Alumno: {nombre_alumno}")
            print(f"   Curso: {curso}")
            print(f"   Nota: {nota}")
            
            # Guardar metadatos en archivo JSON (opcional)
            ruta_metadatos = dir_salida / f"Metadatos_{nombre_seguro}.json"
            with open(ruta_metadatos, "w", encoding="utf-8") as f:
                json.dump(datos["datos"], f, indent=2, ensure_ascii=False)
            
            return str(ruta_completa), ruta_qr
            
        except Exception as e:
            print(f"❌ ERROR al procesar PDF: {e}")
            return None, None
    
    def generar_previsualizacion_qr(self, datos: Dict[str, Any], tamaño: int = 200):
        """
        Genera una previsualización del QR para mostrar en la interfaz.
        
        Args:
            datos: Datos para el QR
            tamaño: Tamaño de la imagen en píxeles
            
        Returns:
            Imagen PIL para mostrar en tkinter
        """
        try:
            clave_privada, _ = self.cargar_claves()
            qr_bytes = self.generar_qr_firmado(datos, clave_privada)
            
            # Abrir imagen PIL
            img = Image.open(qr_bytes)
            # Redimensionar
            img = img.resize((tamaño, tamaño), Image.Resampling.LANCZOS)
            
            return ImageTk.PhotoImage(img)
        except Exception as e:
            print(f"Error generando previsualización: {e}")
            return None
    
    def verificar_diploma(self, ruta_diploma: str) -> bool:
        """
        Verifica la autenticidad de un diploma (implementación básica).
        
        Nota: Esta es una implementación simplificada. En un caso real,
        necesitarías extraer el QR del PDF y verificar la firma.
        
        Args:
            ruta_diploma: Ruta al diploma a verificar
            
        Returns:
            True si el diploma parece ser auténtico (archivo existe y es PDF)
        """
        try:
            if not os.path.exists(ruta_diploma):
                return False
            
            # Verificar que es un PDF válido
            with open(ruta_diploma, "rb") as f:
                reader = PdfReader(f)
                if len(reader.pages) > 0:
                    return True
            
            return False
        except:
            return False

# ============================================================================
# MÓDULO DE VERIFICACIÓN DE DIPLOMAS
# ============================================================================

class GestorClaves:
    """Clase para manejo seguro de claves criptográficas"""
    
    @staticmethod
    def cargar_clave_publica(ruta_clave: str = "claves/clave_publica.pem") -> Optional[rsa.PublicKey]:
        """
        Carga la clave pública desde un archivo PEM.
        
        Args:
            ruta_clave: Ruta al archivo de clave pública
            
        Returns:
            Clave pública RSA o None si hay error
        """
        try:
            ruta = Path(ruta_clave)
            if not ruta.exists():
                # Intentar en el directorio actual
                ruta = Path("clave_publica.pem")
                if not ruta.exists():
                    return None
            
            with open(ruta, "rb") as f:
                contenido = f.read()
                return rsa.PublicKey.load_pkcs1(contenido)
                
        except Exception as e:
            print(f"Error cargando clave pública: {e}")
            return None

class VerificadorCriptografico:
    """Clase para verificación criptográfica de firmas"""
    
    @staticmethod
    def verificar_firma_qr(contenido_qr: str) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        """
        Verifica la firma digital de un contenido QR.
        
        Args:
            contenido_qr: Cadena con el contenido del QR
            
        Returns:
            Tupla con (éxito, mensaje, datos_parseados)
        """
        # Cargar clave pública
        clave_publica = GestorClaves.cargar_clave_publica()
        if not clave_publica:
            return False, "No se pudo cargar la clave pública", None
        
        try:
            # Verificar formato JSON
            if not contenido_qr.strip():
                return False, "El QR está vacío", None
            
            # Intentar parsear como JSON
            try:
                datos_qr = json.loads(contenido_qr)
            except json.JSONDecodeError:
                # Modo compatibilidad con formato antiguo
                return VerificadorCriptografico._verificar_formato_antiguo(contenido_qr, clave_publica)
            
            # Validar estructura requerida
            campos_requeridos = ["datos", "firma", "hash_algoritmo"]
            if not all(campo in datos_qr for campo in campos_requeridos):
                return False, "Estructura de QR inválida (faltan campos)", None
            
            # Verificar algoritmo de hash
            if datos_qr["hash_algoritmo"] != "SHA-256":
                return False, f"Algoritmo de hash no soportado: {datos_qr['hash_algoritmo']}", None
            
            # Convertir firma hexadecimal a bytes
            try:
                firma_bytes = bytes.fromhex(datos_qr["firma"])
            except ValueError:
                return False, "Formato de firma hexadecimal inválido", None
            
            # Convertir datos a string para verificación
            datos_str = json.dumps(datos_qr["datos"], sort_keys=True)
            
            # Verificar firma RSA
            rsa.verify(datos_str.encode('utf-8'), firma_bytes, clave_publica)
            
            # Cálculo de hash adicional para verificación
            hash_calculado = hashlib.sha256(datos_str.encode()).hexdigest()
            
            return True, "Firma digital válida", {
                "datos": datos_qr["datos"],
                "hash_verificado": hash_calculado,
                "timestamp_verificacion": datetime.now().isoformat()
            }
            
        except rsa.VerificationError as e:
            return False, f"Firma digital inválida: {str(e)}", None
        except Exception as e:
            return False, f"Error en verificación: {str(e)}", None
    
    @staticmethod
    def _verificar_formato_antiguo(contenido_qr: str, clave_publica: rsa.PublicKey) -> Tuple[bool, str, Optional[Dict]]:
        """Método para compatibilidad con formato antiguo (datos||firma)"""
        try:
            if "||" not in contenido_qr:
                return False, "Formato de QR inválido", None
            
            datos_texto, firma_hex = contenido_qr.split("||", 1)
            
            try:
                firma_bytes = bytes.fromhex(firma_hex)
            except ValueError:
                return False, "Formato de firma hexadecimal inválido", None
            
            # Verificar firma
            rsa.verify(datos_texto.encode('utf-8'), firma_bytes, clave_publica)
            
            # Parsear datos del formato antiguo
            datos_parseados = {}
            for item in datos_texto.split("|"):
                if ":" in item:
                    key, value = item.split(":", 1)
                    datos_parseados[key.strip()] = value.strip()
            
            return True, "Firma válida (formato antiguo)", {
                "datos": datos_parseados,
                "hash_verificado": hashlib.sha256(datos_texto.encode()).hexdigest(),
                "timestamp_verificacion": datetime.now().isoformat(),
                "advertencia": "Formato antiguo detectado. Considere actualizar."
            }
            
        except rsa.VerificationError:
            return False, "Firma inválida (documento alterado)", None
        except Exception as e:
            return False, f"Error en formato antiguo: {str(e)}", None

class VerificadorDiplomas:
    """Clase para verificar la autenticidad de diplomas"""
    
    @staticmethod
    def verificar_imagen_diploma(ruta_imagen: str) -> Tuple[bool, str, Optional[Dict]]:
        """
        Verifica un diploma a partir de una imagen que contiene un QR.
        
        Args:
            ruta_imagen: Ruta a la imagen del diploma
            
        Returns:
            Tupla con (éxito, mensaje, datos_verificados)
        """
        try:
            # Cargar imagen
            with Image.open(ruta_imagen) as img:
                # Convertir a RGB si es necesario
                if img.mode != 'RGB':
                    img = img.convert('RGB')
                
                # Intentar decodificar QR
                codigos_qr = decode(img, symbols=[ZBarSymbol.QRCODE])
                
                if not codigos_qr:
                    return False, "No se detectó ningún código QR en la imagen", None
                
                # Tomar el primer QR encontrado
                contenido_qr = codigos_qr[0].data.decode('utf-8')
                
                # Verificar firma
                return VerificadorCriptografico.verificar_firma_qr(contenido_qr)
                
        except UnidentifiedImageError:
            return False, "Formato de imagen no reconocido o archivo corrupto", None
        except PermissionError:
            return False, "Sin permisos para leer el archivo", None
        except Exception as e:
            return False, f"Error procesando imagen: {str(e)}", None
    
    @staticmethod
    def escanear_y_verificar():
        """
        Abre un diálogo para seleccionar y verificar una imagen de diploma.
        
        Returns:
            Tupla con (éxito, mensaje, datos, ruta_imagen)
        """
        # Tipos de archivo soportados
        tipos_archivo = [
            ("Imágenes", "*.png;*.jpg;*.jpeg;*.bmp;*.tiff;*.gif"),
            ("Todos los archivos", "*.*")
        ]
        
        ruta_imagen = filedialog.askopenfilename(
            title="Seleccionar imagen del diploma para verificar",
            filetypes=tipos_archivo
        )
        
        if not ruta_imagen:
            return False, "No se seleccionó ninguna imagen", None, None
        
        # Verificar imagen
        es_valido, mensaje, datos = VerificadorDiplomas.verificar_imagen_diploma(ruta_imagen)
        
        return es_valido, mensaje, datos, ruta_imagen

# ============================================================================
# INTERFAZ GRÁFICA UNIFICADA
# ============================================================================

class InterfazUnificada:
    """Interfaz gráfica unificada para generación y verificación de diplomas"""
    
    def __init__(self, root):
        self.root = root
        self.root.title("🎓 Sistema Integral de Diplomas - INGENIERÍA DE SISTEMAS")
        self.root.geometry("1200x750")
        
        # Configurar colores modernos
        self.configurar_estilos()
        
        # Variables de control para generación
        self.directorio_claves = tk.StringVar(value="claves")
        self.ruta_plantilla = tk.StringVar()
        self.directorio_salida = tk.StringVar(value="diplomas")
        self.nombre_alumno = tk.StringVar()
        self.curso = tk.StringVar()
        self.nota = tk.StringVar()
        self.pos_x = tk.DoubleVar(value=450)
        self.pos_y = tk.DoubleVar(value=50)
        self.ancho_qr = tk.DoubleVar(value=100)
        self.alto_qr = tk.DoubleVar(value=100)
        self.institucion = tk.StringVar(value="Universidad Ejemplo")
        self.imagen_qr = None
        
        # Variables para guardado de QR por separado
        self.guardar_qr_separado = tk.BooleanVar(value=False)
        self.directorio_qr_separado = tk.StringVar(value="qrs")
        
        # Variables para verificación
        self.ruta_imagen_verificacion = tk.StringVar()
        self.resultado_verificacion = tk.StringVar(value="Esperando verificación...")
        self.datos_verificados = None
        
        # Inicializar estampador
        self.estampador = EstampadorDiplomas(self.directorio_claves.get())
        
        # Crear widgets
        self.crear_widgets()
        
        # Cargar claves al iniciar
        self.cargar_claves()
    
    def configurar_estilos(self):
        """Configura estilos y colores modernos para la aplicación"""
        
        # Paleta de colores moderna
        self.COLORES = {
            'fondo_principal': "#fffcf0",
            'fondo_secundario': "#ffffff",
            'fondo_widget': '#e9ecef',
            'acento_primario': '#efb810',      # Dorado brillante (primer color)
            'acento_secundario': '#deae34',    # Dorado anaranjado (segundo color)
            'texto_oscuro': '#2c3e50',
            'texto_claro': '#968974',          # Gris cálido (sexto color)
            'texto_blanco': '#ffffff',
            'borde': '#808080',                # Gris medio (séptimo color)
            'exito': '#2ecc71',
            'advertencia': '#cda548',          # Dorado medio (tercer color)
            'error': '#e74c3c',
            'info': '#3498db',
            'qr_fill': '#bc9b59',              # Dorado cálido (cuarto color)
            'qr_background': '#ecf0f1',
            'verificacion_valido': '#27ae60',
            'verificacion_invalido': '#c0392b'
        }
        
        self.root.configure(bg=self.COLORES['fondo_principal'])
        
        # Configurar estilos para ttk
        style = ttk.Style()
        
        # Tema general
        style.theme_use('clam')
        
        # Configurar estilos base
        style.configure('TLabel', 
                       background=self.COLORES['fondo_principal'],
                       foreground=self.COLORES['texto_oscuro'],
                       font=('Segoe UI', 10))
        
        style.configure('TFrame', 
                       background=self.COLORES['fondo_principal'])
        
        style.configure('TLabelframe',
                       background=self.COLORES['fondo_principal'],
                       foreground=self.COLORES['texto_oscuro'],
                       relief='solid',
                       borderwidth=1)
        
        style.configure('TLabelframe.Label',
                       background=self.COLORES['fondo_principal'],
                       foreground=self.COLORES['acento_primario'],
                       font=('Segoe UI', 10, 'bold'))
        
        # Botones normales
        style.configure('TButton',
                       background=self.COLORES['acento_primario'],
                       foreground=self.COLORES['texto_blanco'],
                       borderwidth=1,
                       focusthickness=3,
                       focuscolor='none',
                       font=('Segoe UI', 10, 'bold'),
                       padding=8)
        
        style.map('TButton',
                 background=[('active', self.COLORES['acento_secundario']),
                           ('disabled', '#95a5a6')],
                 foreground=[('disabled', '#7f8c8d')])
        
        # Botón destacado
        style.configure('Accent.TButton',
                       background=self.COLORES['acento_secundario'],
                       foreground=self.COLORES['texto_blanco'],
                       font=('Segoe UI', 11, 'bold'),
                       padding=10)
        
        style.map('Accent.TButton',
                 background=[('active', '#8e44ad'),
                           ('disabled', '#95a5a6')])
        
        # Botón de verificación (éxito)
        style.configure('Success.TButton',
                       background=self.COLORES['verificacion_valido'],
                       foreground=self.COLORES['texto_blanco'],
                       font=('Segoe UI', 10, 'bold'),
                       padding=8)
        
        style.map('Success.TButton',
                 background=[('active', '#229954'),
                           ('disabled', '#95a5a6')])
        
        # Entradas
        style.configure('TEntry',
                       fieldbackground=self.COLORES['fondo_secundario'],
                       foreground=self.COLORES['texto_oscuro'],
                       borderwidth=1,
                       relief='solid',
                       padding=5)
        
        # Spinbox
        style.configure('TSpinbox',
                       fieldbackground=self.COLORES['fondo_secundario'],
                       foreground=self.COLORES['texto_oscuro'],
                       arrowcolor=self.COLORES['acento_primario'],
                       borderwidth=1,
                       relief='solid')
        
        # Notebook (pestañas)
        style.configure('TNotebook',
                       background=self.COLORES['fondo_principal'],
                       borderwidth=0,
                       tabmargins=[2, 5, 2, 0])
        
        style.configure('TNotebook.Tab',
                       background=self.COLORES['fondo_widget'],
                       foreground=self.COLORES['texto_claro'],
                       padding=[15, 5],
                       font=('Segoe UI', 10, 'bold'),
                       borderwidth=1)
        
        style.map('TNotebook.Tab',
                 background=[('selected', self.COLORES['acento_primario']),
                           ('active', self.COLORES['acento_secundario'])],
                 foreground=[('selected', self.COLORES['texto_blanco']),
                           ('active', self.COLORES['texto_blanco'])])
        
        # Scrollbar
        style.configure('TScrollbar',
                       background=self.COLORES['fondo_widget'],
                       troughcolor=self.COLORES['fondo_principal'],
                       borderwidth=0,
                       arrowsize=14)
        
        style.map('TScrollbar',
                 background=[('active', self.COLORES['acento_primario'])])
        
        # Colores para widgets nativos de tkinter
        self.text_bg = self.COLORES['fondo_secundario']
        self.text_fg = self.COLORES['texto_oscuro']
        self.canvas_bg = self.COLORES['fondo_secundario']
    
    def crear_widgets(self):
        """Crea todos los widgets de la interfaz"""
        # Crear Notebook (pestañas)
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Pestaña 1: Configuración
        tab_config = ttk.Frame(notebook, style='TFrame')
        notebook.add(tab_config, text='⚙️ Configuración')
        self.crear_pestana_configuracion(tab_config)
        
        # Pestaña 2: Generar Diploma
        tab_generar = ttk.Frame(notebook, style='TFrame')
        notebook.add(tab_generar, text='🎓 Generar Diploma')
        self.crear_pestana_generar(tab_generar)
        
        # Pestaña 3: Verificar Diploma
        tab_verificar = ttk.Frame(notebook, style='TFrame')
        notebook.add(tab_verificar, text='🔍 Verificar Diploma')
        self.crear_pestana_verificacion(tab_verificar)
        
        # Pestaña 4: Vista Previa
        tab_preview = ttk.Frame(notebook, style='TFrame')
        notebook.add(tab_preview, text='👁️ Vista Previa')
        self.crear_pestana_preview(tab_preview)
        
        # Pestaña 5: Registro
        tab_log = ttk.Frame(notebook, style='TFrame')
        notebook.add(tab_log, text='📋 Registro')
        self.crear_pestana_registro(tab_log)
    
    def crear_pestana_configuracion(self, parent):
        """Crea la pestaña de configuración"""
        # Frame principal con scroll
        main_frame = ttk.Frame(parent)
        main_frame.pack(fill='both', expand=True)
        
        canvas_frame = tk.Canvas(main_frame, bg=self.COLORES['fondo_principal'], highlightthickness=0)
        scrollbar = ttk.Scrollbar(main_frame, orient="vertical", command=canvas_frame.yview)
        scrollable_frame = ttk.Frame(canvas_frame, style='TFrame')
        
        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas_frame.configure(scrollregion=canvas_frame.bbox("all"))
        )
        
        canvas_frame.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas_frame.configure(yscrollcommand=scrollbar.set)
        
        canvas_frame.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        # Grupo: Directorio de Claves
        grupo_claves = ttk.LabelFrame(scrollable_frame, text="🔑 Configuración de Claves RSA", padding=15)
        grupo_claves.grid(row=0, column=0, sticky="ew", padx=5, pady=10)
        
        ttk.Label(grupo_claves, text="Directorio de claves:").grid(row=0, column=0, sticky="w", pady=8)
        ttk.Entry(grupo_claves, textvariable=self.directorio_claves, width=50).grid(row=0, column=1, padx=10, pady=8)
        ttk.Button(grupo_claves, text="Seleccionar...", 
                  command=self.seleccionar_directorio_claves).grid(row=0, column=2, padx=5, pady=8)
        
        ttk.Button(grupo_claves, text="🔐 Generar Nuevas Claves", 
                  command=self.generar_nuevas_claves).grid(row=1, column=0, columnspan=3, pady=15)
        
        # Grupo: Configuración de Salida
        grupo_salida = ttk.LabelFrame(scrollable_frame, text="📁 Configuración de Salida", padding=15)
        grupo_salida.grid(row=1, column=0, sticky="ew", padx=5, pady=10)
        
        ttk.Label(grupo_salida, text="Directorio de salida:").grid(row=0, column=0, sticky="w", pady=8)
        ttk.Entry(grupo_salida, textvariable=self.directorio_salida, width=50).grid(row=0, column=1, padx=10, pady=8)
        ttk.Button(grupo_salida, text="Seleccionar...", 
                  command=self.seleccionar_directorio_salida).grid(row=0, column=2, padx=5, pady=8)
        
        # Grupo: Guardado de QR
        grupo_qr_save = ttk.LabelFrame(scrollable_frame, text="💾 Guardado de QR", padding=15)
        grupo_qr_save.grid(row=2, column=0, sticky="ew", padx=5, pady=10)
        
        ttk.Checkbutton(grupo_qr_save, text="Guardar imagen QR por separado",
                       variable=self.guardar_qr_separado).grid(row=0, column=0, sticky="w", pady=8)
        
        ttk.Label(grupo_qr_save, text="Directorio QR:").grid(row=1, column=0, sticky="w", pady=8)
        ttk.Entry(grupo_qr_save, textvariable=self.directorio_qr_separado, width=40).grid(row=1, column=1, padx=10, pady=8)
        ttk.Button(grupo_qr_save, text="Seleccionar...", 
                  command=self.seleccionar_directorio_qr).grid(row=1, column=2, padx=5, pady=8)
        
        # Grupo: Configuración de Institución
        grupo_inst = ttk.LabelFrame(scrollable_frame, text="🏫 Datos de la Escuela Profesional", padding=15)
        grupo_inst.grid(row=3, column=0, sticky="ew", padx=5, pady=10)
        
        ttk.Label(grupo_inst, text="Escuela Profesional:").grid(row=0, column=0, sticky="w", pady=8)
        ttk.Entry(grupo_inst, textvariable=self.institucion, width=50).grid(row=0, column=1, padx=10, pady=8)
        
        # Estado de las claves
        grupo_estado = ttk.LabelFrame(scrollable_frame, text="📊 Estado del Sistema", padding=15)
        grupo_estado.grid(row=4, column=0, sticky="ew", padx=5, pady=10)
        
        self.label_estado_claves = ttk.Label(grupo_estado, 
                                            text="Estado: Verificando...",
                                            font=('Segoe UI', 10))
        self.label_estado_claves.grid(row=0, column=0, sticky="w", pady=10)
        
        # Iconos de estado
        self.estado_icon = tk.Label(grupo_estado, text="⏳", font=('Segoe UI', 14))
        self.estado_icon.grid(row=0, column=1, padx=10)
        
        # Configurar columnas
        scrollable_frame.columnconfigure(0, weight=1)
        for grupo in [grupo_claves, grupo_salida, grupo_qr_save, grupo_inst, grupo_estado]:
            grupo.columnconfigure(1, weight=1)
    
    def crear_pestana_generar(self, parent):
        """Crea la pestaña para generar diplomas"""
        # Frame principal
        main_frame = ttk.Frame(parent)
        main_frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Panel izquierdo: Formulario
        left_frame = ttk.Frame(main_frame)
        left_frame.pack(side='left', fill='both', expand=True, padx=(0, 15))
        
        # Grupo: Plantilla PDF
        grupo_plantilla = ttk.LabelFrame(left_frame, text="📄 Archivo PDF", padding=15)
        grupo_plantilla.pack(fill='x', pady=(0, 15))
        
        ttk.Label(grupo_plantilla, text="Selecciona el Diploma:").grid(row=0, column=0, sticky="w", pady=8)
        ttk.Entry(grupo_plantilla, textvariable=self.ruta_plantilla, width=40).grid(row=0, column=1, padx=10, pady=8)
        ttk.Button(grupo_plantilla, text="📂 Examinar...", 
                  command=self.seleccionar_plantilla).grid(row=0, column=2, padx=5, pady=8)
        
        # Grupo: Datos del Alumno
        grupo_alumno = ttk.LabelFrame(left_frame, text="👤 Datos del Diploma", padding=15)
        grupo_alumno.pack(fill='x', pady=(0, 15))
        
        ttk.Label(grupo_alumno, text="Nombre del Alumno:").grid(row=0, column=0, sticky="w", pady=8)
        ttk.Entry(grupo_alumno, textvariable=self.nombre_alumno, width=40).grid(row=0, column=1, padx=10, pady=8)
        
        ttk.Label(grupo_alumno, text="Curso:").grid(row=1, column=0, sticky="w", pady=8)
        ttk.Entry(grupo_alumno, textvariable=self.curso, width=40).grid(row=1, column=1, padx=10, pady=8)
        
        ttk.Label(grupo_alumno, text="Nota:").grid(row=2, column=0, sticky="w", pady=8)
        ttk.Entry(grupo_alumno, textvariable=self.nota, width=40).grid(row=2, column=1, padx=10, pady=8)
        
        # Grupo: Posición del QR con Sliders
        grupo_posicion = ttk.LabelFrame(left_frame, text="🎯 Posición y Tamaño del QR (Controles Dinámicos)", padding=15)
        grupo_posicion.pack(fill='x', pady=(0, 15))
        
        # Controles deslizantes para posición X
        ttk.Label(grupo_posicion, text="Posición X:").grid(row=0, column=0, sticky="w", pady=5)
        self.slider_pos_x = ttk.Scale(grupo_posicion, from_=0, to=1000, variable=self.pos_x, 
                                      orient='horizontal', command=self.actualizar_vista_previa_slider)
        self.slider_pos_x.grid(row=0, column=1, padx=10, pady=5, sticky="ew")
        self.entry_pos_x = ttk.Spinbox(grupo_posicion, from_=0, to=1000, textvariable=self.pos_x, 
                                       width=10, command=self.actualizar_vista_previa_desde_spin)
        self.entry_pos_x.grid(row=0, column=2, padx=5, pady=5)
        
        # Controles deslizantes para posición Y
        ttk.Label(grupo_posicion, text="Posición Y:").grid(row=1, column=0, sticky="w", pady=5)
        self.slider_pos_y = ttk.Scale(grupo_posicion, from_=0, to=1000, variable=self.pos_y, 
                                      orient='horizontal', command=self.actualizar_vista_previa_slider)
        self.slider_pos_y.grid(row=1, column=1, padx=10, pady=5, sticky="ew")
        self.entry_pos_y = ttk.Spinbox(grupo_posicion, from_=0, to=1000, textvariable=self.pos_y, 
                                       width=10, command=self.actualizar_vista_previa_desde_spin)
        self.entry_pos_y.grid(row=1, column=2, padx=5, pady=5)
        
        # Controles deslizantes para ancho
        ttk.Label(grupo_posicion, text="Ancho QR:").grid(row=2, column=0, sticky="w", pady=5)
        self.slider_ancho = ttk.Scale(grupo_posicion, from_=10, to=500, variable=self.ancho_qr,
                                     orient='horizontal', command=self.actualizar_vista_previa_slider)
        self.slider_ancho.grid(row=2, column=1, padx=10, pady=5, sticky="ew")
        self.entry_ancho = ttk.Spinbox(grupo_posicion, from_=10, to=500, textvariable=self.ancho_qr,
                                      width=10, command=self.actualizar_vista_previa_desde_spin)
        self.entry_ancho.grid(row=2, column=2, padx=5, pady=5)
        
        # Controles deslizantes para alto
        ttk.Label(grupo_posicion, text="Alto QR:").grid(row=3, column=0, sticky="w", pady=5)
        self.slider_alto = ttk.Scale(grupo_posicion, from_=10, to=500, variable=self.alto_qr,
                                    orient='horizontal', command=self.actualizar_vista_previa_slider)
        self.slider_alto.grid(row=3, column=1, padx=10, pady=5, sticky="ew")
        self.entry_alto = ttk.Spinbox(grupo_posicion, from_=10, to=500, textvariable=self.alto_qr,
                                     width=10, command=self.actualizar_vista_previa_desde_spin)
        self.entry_alto.grid(row=3, column=2, padx=5, pady=5)
        
        # Botones de ajuste rápido
        frame_ajuste_rapido = ttk.Frame(grupo_posicion)
        frame_ajuste_rapido.grid(row=4, column=0, columnspan=3, pady=10)
        
        ttk.Button(frame_ajuste_rapido, text="🔄 Restablecer Valores", 
                  command=self.restablecer_valores_qr).pack(side='left', padx=5)
        ttk.Button(frame_ajuste_rapido, text="💾 Guardar Configuración", 
                  command=self.guardar_configuracion_qr).pack(side='left', padx=5)
        ttk.Button(frame_ajuste_rapido, text="📂 Cargar Configuración", 
                  command=self.cargar_configuracion_qr).pack(side='left', padx=5)
        
        # Botón de generación
        frame_botones = ttk.Frame(left_frame)
        frame_botones.pack(fill='x', pady=20)
        
        ttk.Button(frame_botones, text="🎓 Generar Diploma", 
                  command=self.generar_diploma, style='Accent.TButton').pack(side='left', padx=5)
        
        ttk.Button(frame_botones, text="📤 Generar y Abrir", 
                  command=self.generar_y_abrir).pack(side='left', padx=5)
        
        ttk.Button(frame_botones, text="🗑️ Limpiar Formulario", 
                  command=self.limpiar_formulario).pack(side='left', padx=5)
        
        # Panel derecho: Vista previa QR
        right_frame = ttk.Frame(main_frame)
        right_frame.pack(side='right', fill='y', padx=(10, 0))
        
        grupo_qr = ttk.LabelFrame(right_frame, text="🔳 Vista Previa QR", padding=15)
        grupo_qr.pack(fill='both', expand=True)
        
        # Canvas para mostrar QR
        self.canvas_qr = tk.Canvas(grupo_qr, width=250, height=250, 
                                  bg=self.COLORES['qr_background'], 
                                  highlightthickness=2, 
                                  highlightbackground=self.COLORES['acento_primario'])
        self.canvas_qr.pack(pady=10)
        
        self.label_qr_info = ttk.Label(grupo_qr, 
                                      text="Complete los datos para ver el QR",
                                      font=('Segoe UI', 9))
        self.label_qr_info.pack(pady=5)
        
        ttk.Button(grupo_qr, text="🔄 Actualizar Vista Previa", 
                  command=self.actualizar_vista_previa_qr).pack(pady=15)
        
        # Configurar grid
        grupo_plantilla.columnconfigure(1, weight=1)
        grupo_alumno.columnconfigure(1, weight=1)
        grupo_posicion.columnconfigure(1, weight=1)
    
    def crear_pestana_verificacion(self, parent):
        """Crea la pestaña para verificar diplomas"""
        main_frame = ttk.Frame(parent)
        main_frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Panel izquierdo: Selección de imagen
        left_frame = ttk.Frame(main_frame)
        left_frame.pack(side='left', fill='both', expand=True, padx=(0, 15))
        
        # Grupo: Carga de imagen
        grupo_carga = ttk.LabelFrame(left_frame, text="📄 Cargar Diploma para Verificar", padding=15)
        grupo_carga.pack(fill='x', pady=(0, 15))
        
        ttk.Label(grupo_carga, text="Imagen del diploma:").grid(row=0, column=0, sticky="w", pady=8)
        ttk.Entry(grupo_carga, textvariable=self.ruta_imagen_verificacion, width=40).grid(row=0, column=1, padx=10, pady=8)
        ttk.Button(grupo_carga, text="📂 Seleccionar...", 
                  command=self.seleccionar_imagen_verificacion).grid(row=0, column=2, padx=5, pady=8)
        
        # Botón de verificación
        frame_botones = ttk.Frame(left_frame)
        frame_botones.pack(fill='x', pady=20)
        
        ttk.Button(frame_botones, text="🔍 Verificar Autenticidad", 
                  command=self.verificar_diploma, style='Success.TButton').pack(side='left', padx=5)
        
        ttk.Button(frame_botones, text="🗑️ Limpiar", 
                  command=self.limpiar_verificacion).pack(side='left', padx=5)
        
        # Panel derecho: Resultados de verificación
        right_frame = ttk.Frame(main_frame)
        right_frame.pack(side='right', fill='both', expand=True)
        
        # Grupo: Resultado
        grupo_resultado = ttk.LabelFrame(right_frame, text="📊 Resultado de Verificación", padding=15)
        grupo_resultado.pack(fill='both', expand=True)
        
        self.lbl_resultado_verificacion = tk.Label(
            grupo_resultado,
            text="Seleccione una imagen de diploma para verificar su autenticidad.",
            font=('Segoe UI', 11),
            wraplength=400,
            justify=tk.LEFT,
            bg=self.COLORES['fondo_secundario'],
            relief=tk.SUNKEN,
            padx=10,
            pady=10
        )
        self.lbl_resultado_verificacion.pack(fill='x', pady=(0, 15))
        
        # Grupo: Detalles del diploma
        grupo_detalles = ttk.LabelFrame(right_frame, text="📋 Información del Diploma Verificado", padding=15)
        grupo_detalles.pack(fill='both', expand=True, pady=(10, 0))
        
        self.text_detalles_verificacion = scrolledtext.ScrolledText(grupo_detalles, height=15,
                                                                   bg=self.text_bg, fg=self.text_fg,
                                                                   insertbackground=self.COLORES['acento_primario'],
                                                                   font=('Consolas', 9),
                                                                   wrap='word',
                                                                   relief='solid',
                                                                   borderwidth=1)
        self.text_detalles_verificacion.pack(fill='both', expand=True, padx=5, pady=5)
    
    def crear_pestana_preview(self, parent):
        """Crea la pestaña de vista previa del documento"""
        frame = ttk.Frame(parent)
        frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Información del documento
        grupo_info = ttk.LabelFrame(frame, text="📄 Información del Diploma", padding=15)
        grupo_info.pack(fill='x', pady=(0, 15))
        
        self.text_info = scrolledtext.ScrolledText(grupo_info, height=10, 
                                                  bg=self.text_bg, fg=self.text_fg,
                                                  insertbackground=self.COLORES['acento_primario'],
                                                  font=('Consolas', 9),
                                                  wrap='word',
                                                  relief='solid',
                                                  borderwidth=1)
        self.text_info.pack(fill='both', expand=True, padx=5, pady=5)
        
        # Datos del QR
        grupo_qr_data = ttk.LabelFrame(frame, text="🔍 Contenido del QR", padding=15)
        grupo_qr_data.pack(fill='both', expand=True)
        
        self.text_qr_data = scrolledtext.ScrolledText(grupo_qr_data, height=15,
                                                     bg=self.text_bg, fg=self.text_fg,
                                                     insertbackground=self.COLORES['acento_primario'],
                                                     font=('Consolas', 9),
                                                     wrap='word',
                                                     relief='solid',
                                                     borderwidth=1)
        self.text_qr_data.pack(fill='both', expand=True, padx=5, pady=5)
        
        # Botón para actualizar vista previa
        ttk.Button(frame, text="🔄 Actualizar Vista Previa", 
                  command=self.actualizar_vista_previa_datos).pack(pady=10)
    
    def crear_pestana_registro(self, parent):
        """Crea la pestaña de registro de actividades"""
        frame = ttk.Frame(parent)
        frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        self.text_log = scrolledtext.ScrolledText(frame, height=30,
                                                 bg=self.text_bg, fg=self.text_fg,
                                                 insertbackground=self.COLORES['acento_primario'],
                                                 font=('Consolas', 9),
                                                 wrap='word',
                                                 relief='solid',
                                                 borderwidth=1)
        self.text_log.pack(fill='both', expand=True, padx=5, pady=5)
        
        # Botones para el registro
        frame_botones = ttk.Frame(frame)
        frame_botones.pack(fill='x', pady=10)
        
        ttk.Button(frame_botones, text="🗑️ Limpiar Registro", 
                  command=self.limpiar_registro).pack(side='left', padx=5)
        
        ttk.Button(frame_botones, text="💾 Guardar Registro", 
                  command=self.guardar_registro).pack(side='left', padx=5)
        
        ttk.Button(frame_botones, text="📋 Copiar Registro", 
                  command=self.copiar_registro).pack(side='left', padx=5)
        
        ttk.Button(frame_botones, text="📊 Estadísticas", 
                  command=self.mostrar_estadisticas).pack(side='right', padx=5)
    
    def log(self, mensaje, tipo="info"):
        """Agrega un mensaje al registro con colores según el tipo"""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        # Emoji según el tipo de mensaje
        emoji = {
            "info": "ℹ️",
            "exito": "✅",
            "error": "❌",
            "advertencia": "⚠️",
            "verificacion_valido": "🔍✅",
            "verificacion_invalido": "🔍❌"
        }.get(tipo, "ℹ️")
        
        # Color del texto según el tipo
        color_tags = {
            "info": "info",
            "exito": "exito",
            "error": "error",
            "advertencia": "advertencia",
            "verificacion_valido": "verificacion_valido",
            "verificacion_invalido": "verificacion_invalido"
        }
        
        # Configurar tags de color si no existen
        for tag, color in [("exito", self.COLORES['exito']),
                          ("error", self.COLORES['error']),
                          ("advertencia", self.COLORES['advertencia']),
                          ("info", self.COLORES['info']),
                          ("verificacion_valido", self.COLORES['verificacion_valido']),
                          ("verificacion_invalido", self.COLORES['verificacion_invalido'])]:
            self.text_log.tag_config(tag, foreground=color)
        
        # Insertar mensaje
        self.text_log.insert('end', f"[{timestamp}] {emoji} ", "info")
        self.text_log.insert('end', f"{mensaje}\n", color_tags.get(tipo, "info"))
        self.text_log.see('end')
        print(f"{emoji} {mensaje}")
    
    def cargar_claves(self):
        """Carga las claves y actualiza el estado"""
        try:
            clave_privada, clave_publica = self.estampador.cargar_claves(self.directorio_claves.get())
            if clave_privada and clave_publica:
                self.label_estado_claves.config(text="✅ Claves cargadas correctamente")
                self.estado_icon.config(text="✅", fg=self.COLORES['exito'])
                self.log("Claves RSA cargadas exitosamente", "exito")
            else:
                self.label_estado_claves.config(text="⚠️ Solo clave privada disponible")
                self.estado_icon.config(text="⚠️", fg=self.COLORES['advertencia'])
                self.log("Advertencia: Solo se encontró la clave privada", "advertencia")
        except Exception as e:
            self.label_estado_claves.config(text="❌ Error cargando claves")
            self.estado_icon.config(text="❌", fg=self.COLORES['error'])
            self.log(f"Error cargando claves: {e}", "error")
    
    def seleccionar_directorio_claves(self):
        """Abre un diálogo para seleccionar directorio de claves"""
        directorio = filedialog.askdirectory(
            title="Seleccionar directorio para claves RSA",
            initialdir=self.directorio_claves.get()
        )
        if directorio:
            self.directorio_claves.set(directorio)
            self.estampador = EstampadorDiplomas(directorio)
            self.cargar_claves()
            self.log(f"Directorio de claves cambiado a: {directorio}", "info")
    
    def seleccionar_directorio_salida(self):
        """Abre un diálogo para seleccionar directorio de salida"""
        directorio = filedialog.askdirectory(
            title="Seleccionar directorio para diplomas",
            initialdir=self.directorio_salida.get()
        )
        if directorio:
            self.directorio_salida.set(directorio)
            self.log(f"Directorio de salida cambiado a: {directorio}", "info")
    
    def seleccionar_directorio_qr(self):
        """Abre un diálogo para seleccionar directorio de QR"""
        directorio = filedialog.askdirectory(
            title="Seleccionar directorio para imágenes QR",
            initialdir=self.directorio_qr_separado.get()
        )
        if directorio:
            self.directorio_qr_separado.set(directorio)
            self.log(f"Directorio de QR cambiado a: {directorio}", "info")
    
    def seleccionar_plantilla(self):
        """Abre un diálogo para seleccionar plantilla PDF"""
        archivo = filedialog.askopenfilename(
            title="Seleccionar plantilla PDF",
            filetypes=[("Archivos PDF", "*.pdf"), ("Todos los archivos", "*.*")],
            initialdir="."
        )
        if archivo:
            self.ruta_plantilla.set(archivo)
            self.log(f"Plantilla seleccionada: {archivo}", "info")
    
    def seleccionar_imagen_verificacion(self):
        """Abre un diálogo para seleccionar imagen de diploma para verificar"""
        archivo = filedialog.askopenfilename(
            title="Seleccionar imagen del diploma",
            filetypes=[
                ("Imágenes", "*.png;*.jpg;*.jpeg;*.bmp;*.tiff;*.gif"),
                ("Todos los archivos", "*.*")
            ],
            initialdir="."
        )
        if archivo:
            self.ruta_imagen_verificacion.set(archivo)
            self.log(f"Imagen para verificación seleccionada: {archivo}", "info")
    
    def generar_nuevas_claves(self):
        """Genera un nuevo par de claves RSA"""
        respuesta = messagebox.askyesno(
            "🔐 Generar nuevas claves",
            "¿Está seguro de generar nuevas claves RSA?\n\n"
            "⚠️ ADVERTENCIA: Esto sobrescribirá las claves existentes.\n"
            "Los diplomas generados con las claves antiguas no podrán verificarse.",
            icon='warning'
        )
        
        if respuesta:
            try:
                # Generar claves
                pub, priv = self.estampador.generar_claves()
                
                # Guardar claves
                ruta_privada = Path(self.directorio_claves.get()) / "clave_privada.pem"
                ruta_publica = Path(self.directorio_claves.get()) / "clave_publica.pem"
                
                with open(ruta_privada, "wb") as f:
                    f.write(priv.save_pkcs1())
                with open(ruta_publica, "wb") as f:
                    f.write(pub.save_pkcs1())
                
                self.label_estado_claves.config(text="✅ Nuevas claves generadas")
                self.estado_icon.config(text="✅", fg=self.COLORES['exito'])
                self.log("✅ Nuevas claves RSA generadas exitosamente", "exito")
                messagebox.showinfo("✅ Éxito", "Nuevas claves RSA generadas exitosamente")
                
            except Exception as e:
                self.log(f"❌ Error generando claves: {e}", "error")
                messagebox.showerror("❌ Error", f"Error generando claves: {e}")
    
    def actualizar_vista_previa_qr(self):
        """Actualiza la vista previa del QR"""
        if not all([self.nombre_alumno.get(), self.curso.get(), self.nota.get()]):
            messagebox.showwarning("⚠️ Datos incompletos", 
                                 "Complete todos los datos del alumno para generar la vista previa")
            return
        
        try:
            # Crear datos para el QR
            datos_extra = {
                "institucion": self.institucion.get(),
                "validez": "indefinida",
                "codigo_verificacion": datetime.now().strftime("%Y%m%d%H%M%S")
            }
            
            datos = self.estampador.crear_datos_firmados(
                nombre_alumno=self.nombre_alumno.get(),
                curso=self.curso.get(),
                nota=self.nota.get(),
                datos_extra=datos_extra
            )
            
            # Generar imagen del QR
            imagen_qr = self.estampador.generar_previsualizacion_qr(datos, tamaño=200)
            
            if imagen_qr:
                self.imagen_qr = imagen_qr  # Mantener referencia
                self.canvas_qr.delete("all")
                self.canvas_qr.create_image(125, 125, image=self.imagen_qr)
                self.label_qr_info.config(text="✅ QR generado correctamente")
                self.log("Vista previa del QR actualizada", "exito")
                
                # Actualizar también la información del QR en la pestaña de vista previa
                self.actualizar_vista_previa_datos()
            
        except Exception as e:
            self.log(f"❌ Error generando vista previa QR: {e}", "error")
            messagebox.showerror("❌ Error", f"Error generando vista previa: {e}")
    
    def actualizar_vista_previa_slider(self, *args):
        """Actualiza la vista previa cuando se mueven los sliders"""
        self.actualizar_vista_previa_qr()
    
    def actualizar_vista_previa_desde_spin(self):
        """Actualiza la vista previa cuando se cambian los valores en spinbox"""
        # Actualizar sliders para que coincidan con spinboxes
        self.slider_pos_x.set(self.pos_x.get())
        self.slider_pos_y.set(self.pos_y.get())
        self.slider_ancho.set(self.ancho_qr.get())
        self.slider_alto.set(self.alto_qr.get())
        self.actualizar_vista_previa_qr()
    
    def restablecer_valores_qr(self):
        """Restablece los valores de posición y tamaño a los predeterminados"""
        self.pos_x.set(450)
        self.pos_y.set(50)
        self.ancho_qr.set(100)
        self.alto_qr.set(100)
        self.actualizar_vista_previa_desde_spin()
        self.log("Valores de QR restablecidos a predeterminados", "info")
    
    def guardar_configuracion_qr(self):
        """Guarda la configuración de QR en un archivo JSON"""
        archivo = filedialog.asksaveasfilename(
            title="💾 Guardar configuración QR",
            defaultextension=".json",
            filetypes=[("Archivos JSON", "*.json"), ("Todos los archivos", "*.*")],
            initialfile=f"config_qr_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        
        if archivo:
            try:
                config = {
                    "posicion_x": self.pos_x.get(),
                    "posicion_y": self.pos_y.get(),
                    "ancho_qr": self.ancho_qr.get(),
                    "alto_qr": self.alto_qr.get(),
                    "guardar_qr_separado": self.guardar_qr_separado.get(),
                    "directorio_qr": self.directorio_qr_separado.get(),
                    "fecha_guardado": datetime.now().isoformat()
                }
                
                with open(archivo, 'w', encoding='utf-8') as f:
                    json.dump(config, f, indent=2, ensure_ascii=False)
                
                self.log(f"Configuración QR guardada en: {archivo}", "exito")
                messagebox.showinfo("💾 Éxito", f"Configuración guardada en:\n{archivo}")
            except Exception as e:
                self.log(f"❌ Error guardando configuración: {e}", "error")
                messagebox.showerror("❌ Error", f"Error guardando configuración: {e}")
    
    def cargar_configuracion_qr(self):
        """Carga la configuración de QR desde un archivo JSON"""
        archivo = filedialog.askopenfilename(
            title="📂 Cargar configuración QR",
            filetypes=[("Archivos JSON", "*.json"), ("Todos los archivos", "*.*")],
            initialdir="."
        )
        
        if archivo:
            try:
                with open(archivo, 'r', encoding='utf-8') as f:
                    config = json.load(f)
                
                # Cargar valores
                self.pos_x.set(config.get("posicion_x", 450))
                self.pos_y.set(config.get("posicion_y", 50))
                self.ancho_qr.set(config.get("ancho_qr", 100))
                self.alto_qr.set(config.get("alto_qr", 100))
                self.guardar_qr_separado.set(config.get("guardar_qr_separado", False))
                self.directorio_qr_separado.set(config.get("directorio_qr", "qrs"))
                
                # Actualizar sliders
                self.actualizar_vista_previa_desde_spin()
                
                self.log(f"Configuración QR cargada desde: {archivo}", "exito")
                messagebox.showinfo("📂 Éxito", f"Configuración cargada desde:\n{archivo}")
            except Exception as e:
                self.log(f"❌ Error cargando configuración: {e}", "error")
                messagebox.showerror("❌ Error", f"Error cargando configuración: {e}")
    
    def actualizar_vista_previa_datos(self):
        """Actualiza la vista previa de los datos del diploma"""
        if not all([self.nombre_alumno.get(), self.curso.get(), self.nota.get()]):
            return
        
        try:
            # Crear datos
            datos_extra = {
                "institucion": self.institucion.get(),
                "validez": "indefinida",
                "codigo_verificacion": datetime.now().strftime("%Y%m%d%H%M%S")
            }
            
            datos = self.estampador.crear_datos_firmados(
                nombre_alumno=self.nombre_alumno.get(),
                curso=self.curso.get(),
                nota=self.nota.get(),
                datos_extra=datos_extra
            )
            
            # Mostrar información del diploma
            info_text = f"""🎓 INFORMACIÓN DEL DIPLOMA
{'═' * 40}
👤 Alumno: {self.nombre_alumno.get()}
📚 Curso: {self.curso.get()}
📊 Nota: {self.nota.get()}
🏫 Institución: {self.institucion.get()}
📅 Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

🔳 CONFIGURACIÓN QR
{'═' * 40}
📍 Posición: ({self.pos_x.get()}, {self.pos_y.get()})
📏 Tamaño: {self.ancho_qr.get()} x {self.alto_qr.get()}
💾 Guardar QR separado: {'Sí' if self.guardar_qr_separado.get() else 'No'}
📁 Directorio QR: {self.directorio_qr_separado.get()}

📄 PLANTILLA: {self.ruta_plantilla.get() or 'No seleccionada'}
📁 SALIDA: {self.directorio_salida.get()}"""
            
            self.text_info.delete(1.0, 'end')
            self.text_info.insert(1.0, info_text)
            
            # Aplicar formato a los títulos
            self.text_info.tag_add("titulo", "1.0", "1.26")
            self.text_info.tag_add("subtitulo", "9.0", "9.17")
            self.text_info.tag_config("titulo", font=('Consolas', 10, 'bold'), foreground=self.COLORES['acento_primario'])
            self.text_info.tag_config("subtitulo", font=('Consolas', 9, 'bold'), foreground=self.COLORES['acento_secundario'])
            
            # Mostrar datos del QR
            qr_text = json.dumps(datos["datos"], indent=2, ensure_ascii=False)
            self.text_qr_data.delete(1.0, 'end')
            self.text_qr_data.insert(1.0, qr_text)
            
        except Exception as e:
            self.log(f"Error actualizando vista previa: {e}", "error")
    
    def generar_diploma(self):
        """Genera el diploma con los datos proporcionados"""
        # Validar datos requeridos
        if not self.ruta_plantilla.get():
            messagebox.showerror("❌ Error", "Debe seleccionar una plantilla PDF")
            return
        
        if not all([self.nombre_alumno.get(), self.curso.get(), self.nota.get()]):
            messagebox.showerror("❌ Error", "Complete todos los datos del alumno")
            return
        
        # Mostrar diálogo de confirmación
        confirmacion = messagebox.askyesno(
            "🎓 Confirmar generación",
            f"¿Generar diploma para {self.nombre_alumno.get()}?\n\n"
            f"📚 Curso: {self.curso.get()}\n"
            f"📊 Nota: {self.nota.get()}\n"
            f"📍 Posición QR: ({self.pos_x.get()}, {self.pos_y.get()})\n"
            f"📏 Tamaño QR: {self.ancho_qr.get()} x {self.alto_qr.get()}\n"
            f"💾 Guardar QR separado: {'Sí' if self.guardar_qr_separado.get() else 'No'}\n\n"
            f"El diploma se guardará en:\n{self.directorio_salida.get()}",
            icon='info'
        )
        
        if not confirmacion:
            return
        
        # Crear datos extra
        datos_extra = {
            "institucion": self.institucion.get(),
            "validez": "indefinida",
            "codigo_verificacion": datetime.now().strftime("%Y%m%d%H%M%S")
        }
        
        # Actualizar estado
        self.label_estado_claves.config(text="⏳ Generando diploma...")
        self.estado_icon.config(text="⏳", fg=self.COLORES['advertencia'])
        
        # Generar en un hilo separado para no bloquear la interfaz
        def tarea_generacion():
            try:
                resultado = self.estampador.estampar_diploma(
                    ruta_plantilla=self.ruta_plantilla.get(),
                    nombre_alumno=self.nombre_alumno.get(),
                    curso=self.curso.get(),
                    nota=self.nota.get(),
                    posicion_qr=(self.pos_x.get(), self.pos_y.get()),
                    tamaño_qr=(self.ancho_qr.get(), self.alto_qr.get()),
                    datos_extra=datos_extra,
                    directorio_salida=self.directorio_salida.get(),
                    guardar_qr_separado=self.guardar_qr_separado.get(),
                    directorio_qr=self.directorio_qr_separado.get() if self.guardar_qr_separado.get() else None
                )
                
                if resultado[0]:
                    self.log(f"✅ Diploma generado exitosamente: {resultado[0]}", "exito")
                    if resultado[1]:
                        self.log(f"✅ QR guardado por separado: {resultado[1]}", "exito")
                    
                    self.label_estado_claves.config(text="✅ Diploma generado")
                    self.estado_icon.config(text="✅", fg=self.COLORES['exito'])
                    
                    # Mostrar mensaje de éxito
                    mensaje_exito = f"✅ DIPLOMA GENERADO EXITOSAMENTE\n\nArchivo: {resultado[0]}"
                    if resultado[1]:
                        mensaje_exito += f"\n\n🔳 QR guardado: {resultado[1]}"
                    
                    # Preguntar si desea abrir el archivo
                    respuesta = messagebox.askyesno(
                        "✅ Éxito", 
                        mensaje_exito + "\n\n¿Desea abrir el diploma?",
                        icon='info'
                    )
                    
                    if respuesta:
                        webbrowser.open(resultado[0])
                        if resultado[1]:
                            # También abrir la imagen QR si está disponible
                            respuesta_qr = messagebox.askyesno(
                                "Abrir QR",
                                "¿Desea abrir también la imagen QR?",
                                icon='question'
                            )
                            if respuesta_qr:
                                webbrowser.open(resultado[1])
                    
                    # Actualizar vista previa
                    self.actualizar_vista_previa_datos()
                else:
                    self.log("❌ Error generando diploma", "error")
                    self.label_estado_claves.config(text="❌ Error generando diploma")
                    self.estado_icon.config(text="❌", fg=self.COLORES['error'])
                    messagebox.showerror("❌ Error", "No se pudo generar el diploma")
                    
            except Exception as e:
                error_msg = f"Error generando diploma: {e}"
                self.log(f"❌ {error_msg}", "error")
                self.label_estado_claves.config(text="❌ Error generando diploma")
                self.estado_icon.config(text="❌", fg=self.COLORES['error'])
                messagebox.showerror("❌ Error", error_msg)
        
        # Ejecutar en hilo separado
        threading.Thread(target=tarea_generacion, daemon=True).start()
    
    def verificar_diploma(self):
        """Verifica la autenticidad de un diploma a partir de una imagen"""
        if not self.ruta_imagen_verificacion.get():
            messagebox.showerror("❌ Error", "Debe seleccionar una imagen del diploma para verificar")
            return
        
        # Actualizar estado
        self.lbl_resultado_verificacion.config(
            text="🔍 Verificando diploma...\n\nEsto puede tomar unos segundos.",
            fg=self.COLORES['advertencia']
        )
        self.root.update_idletasks() 
        
        # Verificar en un hilo separado para no bloquear la interfaz
        def tarea_verificacion():
            try:
                es_valido, mensaje, datos, ruta_imagen = VerificadorDiplomas.escanear_y_verificar()
                
                if ruta_imagen is None:
                    return  # Usuario canceló
                
                if es_valido and datos:
                    # Éxito - Documento auténtico
                    self.lbl_resultado_verificacion.config(
                        text="✅ DOCUMENTO AUTÉNTICO\n\n" +
                             "La verificación criptográfica RSA-2048 fue exitosa.",
                        fg=self.COLORES['verificacion_valido'],
                        font=('Segoe UI', 12, 'bold')
                    )
                    
                    # Formatear detalles
                    detalles_texto = "📋 INFORMACIÓN CERTIFICADA:\n" + "="*50 + "\n\n"
                    
                    for clave, valor in datos["datos"].items():
                        detalles_texto += f"• {clave.replace('_', ' ').title()}: {valor}\n"
                    
                    detalles_texto += "\n" + "="*50 + "\n"
                    detalles_texto += f"🔐 Hash SHA-256: {datos.get('hash_verificado', 'N/A')}\n"
                    detalles_texto += f"🕒 Verificado el: {datos.get('timestamp_verificacion', 'N/A')}\n"
                    
                    if 'advertencia' in datos:
                        detalles_texto += f"\n⚠️ NOTA: {datos['advertencia']}\n"
                    
                    self.text_detalles_verificacion.delete(1.0, 'end')
                    self.text_detalles_verificacion.insert(1.0, detalles_texto)
                    
                    self.log(f"✅ Diploma verificado exitosamente: {ruta_imagen}", "verificacion_valido")
                    
                    # Mostrar mensaje de éxito
                    messagebox.showinfo(
                        "Verificación Exitosa",
                        "✅ FIRMA DIGITAL VÁLIDA\n\n"
                        "Este documento fue emitido por la autoridad correspondiente\n"
                        "y no ha sido alterado desde su creación.\n\n"
                        "La firma RSA-2048 con SHA-256 ha sido verificada correctamente."
                    )
                    
                else:
                    # Fracaso - Posible fraude
                    self.lbl_resultado_verificacion.config(
                        text="❌ ALERTA DE INTEGRIDAD\n\n" + mensaje,
                        fg=self.COLORES['verificacion_invalido'],
                        font=('Segoe UI', 12, 'bold')
                    )
                    
                    detalles_texto = "🚫 Este documento no pudo ser verificado.\n\n"
                    detalles_texto += "Posibles causas:\n"
                    detalles_texto += "• El documento ha sido alterado después de su emisión\n"
                    detalles_texto += "• El código QR es falso o fue regenerado\n"
                    detalles_texto += "• La clave pública no corresponde con la firma\n"
                    detalles_texto += "• El documento no fue emitido por este sistema\n\n"
                    detalles_texto += f"Archivo: {ruta_imagen}"
                    
                    self.text_detalles_verificacion.delete(1.0, 'end')
                    self.text_detalles_verificacion.insert(1.0, detalles_texto)
                    
                    self.log(f"❌ Diploma no verificado: {mensaje}", "verificacion_invalido")
                    
                    # Mostrar alerta
                    messagebox.showerror(
                        "Fraude Detectado",
                        "🚫 ALERTA DE SEGURIDAD\n\n"
                        "La verificación criptográfica ha fallado.\n\n"
                        "Este documento:\n"
                        "• Puede haber sido modificado ilegítimamente\n"
                        "• Podría ser una falsificación\n"
                        "• No fue emitido por el sistema oficial\n\n"
                        "Contacte a las autoridades correspondientes."
                    )
                    
            except Exception as e:
                error_msg = f"Error verificando diploma: {e}"
                self.lbl_resultado_verificacion.config(
                    text=f"❌ Error en verificación:\n{str(e)}",
                    fg=self.COLORES['error']
                )
                self.log(f"❌ {error_msg}", "error")
                messagebox.showerror("❌ Error", error_msg)
        
        # Ejecutar en hilo separado
        threading.Thread(target=tarea_verificacion, daemon=True).start()
    
    def generar_y_abrir(self):
        """Genera el diploma y lo abre después"""
        self.generar_diploma()
    
    def limpiar_formulario(self):
        """Limpia todos los campos del formulario de generación"""
        self.nombre_alumno.set("")
        self.curso.set("")
        self.nota.set("")
        self.ruta_plantilla.set("")
        self.canvas_qr.delete("all")
        self.label_qr_info.config(text="Complete los datos para ver el QR")
        self.text_info.delete(1.0, 'end')
        self.text_qr_data.delete(1.0, 'end')
        self.log("Formulario de generación limpiado", "info")
    
    def limpiar_verificacion(self):
        """Limpia todos los campos de verificación"""
        self.ruta_imagen_verificacion.set("")
        self.lbl_resultado_verificacion.config(
            text="Seleccione una imagen de diploma para verificar su autenticidad.",
            fg=self.COLORES['texto_oscuro'],
            font=('Segoe UI', 11)
        )
        self.text_detalles_verificacion.delete(1.0, 'end')
        self.log("Formulario de verificación limpiado", "info")
    
    def limpiar_registro(self):
        """Limpia el registro de actividades"""
        self.text_log.delete(1.0, 'end')
        self.log("Registro limpiado", "info")
    
    def guardar_registro(self):
        """Guarda el registro en un archivo"""
        archivo = filedialog.asksaveasfilename(
            title="💾 Guardar registro",
            defaultextension=".log",
            filetypes=[("Archivos de texto", "*.txt"), ("Archivos JSON", "*.json"), ("Todos los archivos", "*.*")],
            initialfile=f"registro_diplomas_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        )
        
        if archivo:
            try:
                with open(archivo, 'w', encoding='utf-8') as f:
                    contenido = self.text_log.get(1.0, 'end')
                    # Limpiar códigos de color si es un archivo de texto
                    import re
                    contenido_limpio = re.sub(r'\x1b\[[0-9;]*m', '', contenido)
                    f.write(contenido_limpio)
                
                self.log(f"Registro guardado en: {archivo}", "exito")
                messagebox.showinfo("💾 Éxito", f"Registro guardado en:\n{archivo}")
            except Exception as e:
                self.log(f"❌ Error guardando registro: {e}", "error")
                messagebox.showerror("❌ Error", f"Error guardando registro: {e}")
    
    def copiar_registro(self):
        """Copia el registro al portapapeles"""
        self.root.clipboard_clear()
        contenido = self.text_log.get(1.0, 'end')
        self.root.clipboard_append(contenido)
        self.log("Registro copiado al portapapeles", "exito")
        messagebox.showinfo("📋 Copiado", "Registro copiado al portapapeles")
    
    def mostrar_estadisticas(self):
        """Muestra estadísticas básicas del registro"""
        contenido = self.text_log.get(1.0, 'end')
        
        # Contar diferentes tipos de mensajes
        total_lineas = contenido.count('\n')
        exitos = contenido.count('✅')
        errores = contenido.count('❌')
        advertencias = contenido.count('⚠️')
        verificaciones_validas = contenido.count('🔍✅')
        verificaciones_invalidas = contenido.count('🔍❌')
        
        stats = f"""📊 ESTADÍSTICAS DEL REGISTRO
{'═' * 40}
📈 Total de entradas: {total_lineas}
✅ Éxitos: {exitos}
❌ Errores: {errores}
⚠️ Advertencias: {advertencias}
🔍✅ Verificaciones válidas: {verificaciones_validas}
🔍❌ Verificaciones inválidas: {verificaciones_invalidas}

⏰ Registro iniciado: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"""
        
        messagebox.showinfo("📊 Estadísticas", stats)


def main():
    """Función principal con interfaz gráfica unificada"""
    # Crear ventana principal
    root = tk.Tk()
    
    # Configurar título
    root.title("🎓 Sistema Integral de Diplomas - INGENIERÍA DE SISTEMAS")
    
    try:
        # Intenta cargar un icono si existe
        icon_paths = ['icon.ico', 'icon.png', 'diploma.ico']
        for icon_path in icon_paths:
            if os.path.exists(icon_path):
                root.iconbitmap(icon_path)
                break
    except:
        pass
    
    # Configurar tamaño mínimo
    root.minsize(1000, 700)
    
    # Centrar ventana
    window_width = 1200
    window_height = 750
    screen_width = root.winfo_screenwidth()
    screen_height = root.winfo_screenheight()
    center_x = int(screen_width/2 - window_width/2)
    center_y = int(screen_height/2 - window_height/2)
    root.geometry(f'{window_width}x{window_height}+{center_x}+{center_y}')
    
    # Crear aplicación
    app = InterfazUnificada(root)
    
    # Configurar cierre seguro
    def on_closing():
        if messagebox.askokcancel("Salir", "¿Está seguro de que desea salir?"):
            root.destroy()
    
    root.protocol("WM_DELETE_WINDOW", on_closing)
    
    # Iniciar bucle principal
    root.mainloop()


# Ejecutar interfaz gráfica
if __name__ == "__main__":
    # Verificar dependencias
    try:
        import rsa
        import qrcode
        import pypdf
        from PIL import Image
        from pyzbar import pyzbar
        main()
    except ImportError as e:
        print("❌ ERROR: Faltan dependencias requeridas")
        print(f"Detalles: {e}")
        print("\n📦 Instale las dependencias con:")
        print("pip install rsa qrcode[pil] pypdf pillow pyzbar")
        input("\nPresione Enter para salir...")