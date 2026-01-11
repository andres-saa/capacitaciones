from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from recuperados.routers.capacitaciones import router as capacitaciones_router
import os

# Asegúrate de crear las carpetas si no existen (evita errores 500)
os.makedirs("uploads", exist_ok=True)
os.makedirs("thumbnails", exist_ok=True)
os.makedirs("attachments", exist_ok=True)

app = FastAPI()

# --- CORRECCIÓN AQUÍ ---

# 1. Para las miniaturas:
# En el HTML usamos: <img src="/thumbnails/abc.jpg">
# Por lo tanto, aquí debemos montar "/thumbnails", NO "/static_thumbs"
app.mount("/thumbnails", StaticFiles(directory="thumbnails"), name="thumbnails")

# 2. Para los videos:
# En el HTML (watch.html) usamos: <video src="/static_videos/abc.mp4">
# Aquí SÍ está bien usar "/static_videos" si así lo dejaste en el HTML
app.mount("/static_videos", StaticFiles(directory="uploads"), name="static_videos")

# 3. Para los adjuntos:
app.mount("/videos/assets", StaticFiles(directory="attachments"), name="attachments")

app.include_router(capacitaciones_router)