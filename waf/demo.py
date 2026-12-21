'''Stateless teaching site. Run with python -m waf.demo on loopback only.'''
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .engine import Policy

SITE = Path(__file__).resolve().parents[1] / 'web' / 'demo'
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=['127.0.0.1', 'localhost'])

GUIDES = {
    'Règles HTTP': 'La politique définit les méthodes et les chemins autorisés.',
    'Journal WAF': 'Dans le tableau de bord, consultez les décisions HTTP récentes.',
    'Limitation du débit': 'Le code 429 invite le client à attendre avant de réessayer.',
    'Réseau IPv4': 'Le pare-feu réseau examine les adresses, les ports et les protocoles.',
}


@app.middleware('http')
async def local_demo(request: Request, call_next):
    if request.method == 'POST' and request.headers.get('content-type') != 'application/json':
        return JSONResponse({'message': 'Format JSON requis.'}, 415)
    response = await call_next(request)
    response.headers['Cache-Control'] = 'no-store'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Content-Security-Policy'] = (
        '''default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self' '''.rstrip()
    )
    return response


@app.get('/')
def home():
    return FileResponse(SITE / 'index.html')


@app.get('/demo.css')
def css():
    return FileResponse(SITE / 'demo.css', media_type='text/css')


@app.get('/demo.js')
def javascript():
    return FileResponse(SITE / 'demo.js', media_type='text/javascript')


@app.get('/search')
def search(q: str = ''):
    term = q.strip().casefold()
    results = [f'{key} — {value}' for key, value in GUIDES.items()
               if term in (key + ' ' + value).casefold()]
    return {'message': chr(10).join(results) or 'Aucun guide trouvé.'}


class Login(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    alias: str = Field(max_length=32)
    code: str = Field(max_length=16)


@app.post('/login')
def login(form: Login):
    if (form.alias, form.code) != ('demo', '2026'):
        return JSONResponse({'message': 'Identifiants fictifs incorrects.'}, 401)
    return {'message': 'Connexion simulée réussie. Aucune session créée.'}


class Contact(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    message: str = Field(min_length=1, max_length=500)


@app.post('/contact')
def contact(form: Contact):
    if not form.message.strip():
        return JSONResponse({'message': 'Saisissez un message.'}, 400)
    return {'message': 'Message accepté pour la démonstration. Aucun envoi ni stockage.'}


@app.get('/private')
def example():
    return {'message': 'La requête a atteint le site. Seule une réponse fictive est disponible.'}


if __name__ == '__main__':
    uvicorn.run(app, host='127.0.0.1', port=Policy.load().upstream_port,
                access_log=False, proxy_headers=False)
