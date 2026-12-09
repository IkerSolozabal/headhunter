# headhunter

Extractor de **IOC** (Indicators of Compromise) para correos `.eml`. Web estática, pensada para GitHub Pages, que procesa el archivo **íntegramente en tu navegador**: el correo nunca se sube a ningún servidor.

Arrastras un `.eml` y obtienes, clasificados y seleccionables:

| Categoría | Qué incluye |
|---|---|
| **Direcciones IP** | IPv4 e IPv6 de todas las cabeceras (`Received`, `X-Originating-IP`, `Authentication-Results`, `Received-SPF`…) y del cuerpo. Marca IPs privadas/reservadas, el número de salto `Received` y, con IPinfo, ASN, organización y país. |
| **Dominios** | Dominio registrable (eTLD+1) de remitentes, destinatarios, URLs, hostnames, `DKIM d=`, `smtp.mailfrom`, `header.from`, Message-ID… |
| **Hostnames** | FQDN completos (`mail-sor-f41.google.com`) y nombres HELO sin dominio (`WIN-8K2JD7`). |
| **URLs** | Del cuerpo de texto y HTML (`href`, `src`, `action`), cabeceras (`List-Unsubscribe`), adjuntos HTML/texto y cadenas de adjuntos binarios (p. ej. `/URI` de PDFs). Revierte defang (`hxxp`, `[.]`), desenvuelve URLs reescritas (SafeLinks, Proofpoint…) y, opcionalmente, sigue sus redirecciones. |
| **Emails** | `From`, `To`, `Cc`, `Reply-To`, `Return-Path`, `Sender`, `Delivered-To`, `X-Original-To`, `envelope-from`, `mailto:`, cuerpo… |
| **Hashes** | MD5, SHA1 y SHA256 de cada adjunto (y del propio `.eml`). |
| **Ficheros adjuntos** | Nombre, tipo MIME y tamaño. |
| **Otros** | `Message-ID`, `In-Reply-To`, `References`, `X-Mailer`, `User-Agent`… |

Además muestra un resumen con asunto, remitente, resultados **SPF / DKIM / DMARC** y avisos de discrepancias `Reply-To ≠ From` / `Return-Path ≠ From`.

## Uso

1. Abre la web y arrastra un `.eml` (o haz clic para elegirlo, o pégalo con `Ctrl+V`).
2. Filtra por categoría o texto, y selecciona IOC individualmente, por grupo o todos.
3. Pulsa **Copiar**: se copian al portapapeles **uno por línea**.
   - Activa **Defang** para copiarlos neutralizados (`hxxps://evil[.]com`, `1[.]2[.]3[.]4`).
   - **Solo IPs públicas** (activado por defecto) oculta privadas, loopback, CGNAT, etc.

Hay un botón **Probar con un ejemplo** que carga [`samples/ejemplo-phishing.eml`](samples/ejemplo-phishing.eml).

## Lista blanca

Los IOC que coinciden con la lista blanca **se muestran atenuados, no se pueden seleccionar y nunca se copian** (ni con *Todo*, ni con *Copiar grupo*). El interruptor **Ocultar lista blanca** los quita de la vista.

Hay dos listas que se suman:

- **[`whitelist.txt`](whitelist.txt)** en la raíz del sitio: compartida, se edita en el repo y se publica con cada push.
- **Lista local** de cada navegador: en ⚙ Ajustes, o con el botón **+ Lista blanca** que aparece al pasar el ratón por un IOC (y *Quitar de lista blanca* para deshacerlo).

Formato, una regla por línea (`#` para comentarios):

| Regla | Cubre |
|---|---|
| `google.com` o `*.google.com` | Ese dominio y sus subdominios (hostnames). **No** cubre URLs ni emails: los atacantes alojan phishing en `storage.googleapis.com`, Firebase, SharePoint… y usan cuentas de Gmail u Outlook. |
| `google.com +url` | Lo anterior y, además, las URLs de esos hosts. |
| `@empresa.com` | Todos los emails de ese dominio (y subdominios). |
| `alguien@empresa.com` | Ese email. |
| `8.8.8.8` / `10.0.0.0/8` / `2001:db8::/32` | IP exacta o rango CIDR. Con `+url`, también URLs con esas IPs. |
| `https://empresa.com/` | URLs que empiezan por ese prefijo. |
| hash MD5/SHA1/SHA256 | Ese hash. |
| `/^Microsoft Outlook/i` | Expresión regular sobre el valor del IOC. |
| cualquier otro texto | Coincidencia exacta, sin distinguir mayúsculas (p. ej. un `X-Mailer`). |

## URLs envueltas y redirecciones

**Desenvolver (siempre, sin conexión).** Muchas URLs llevan la URL real dentro. headhunter la extrae sin visitar nada y la añade como otro IOC con la etiqueta *Desenvuelta*:
Microsoft SafeLinks, Proofpoint URL Defense v1/v2/v3, Google, Facebook, LinkedIn, YouTube, Slack, Barracuda, Trend Micro, Sophos, Cisco, Symantec, FireEye y cualquier parámetro de redirección (`?url=`, `?redirect=`, `?u=`… también en base64).

**Seguir redirecciones (bajo demanda).** El botón **Seguir redirecciones** del grupo URLs visita cada URL (salvo las de la lista blanca) y añade **cada salto** de la cadena como IOC (URL, hostname y dominio) con la etiqueta *Redirección*. Debajo de la URL original se ve el destino final y su código HTTP. Sigue:

- redirecciones HTTP 3xx (`Location`), cabecera `Refresh`, `<meta http-equiv="refresh">` y `window.location` / `location.replace` simples;
- hasta 10 saltos, 8 s por salto, con detección de bucles.

El navegador no puede hacerlo solo (CORS oculta las redirecciones a otros dominios), así que se usa un **Cloudflare Worker** propio, en [`worker/`](worker/). Por defecto la web usa `https://redirects.sogra.es/`; se cambia en ⚙ Ajustes, donde también se puede activar la resolución automática al analizar (desactivada por defecto).

> ⚠️ Visitar una URL de phishing puede avisar al atacante de que su correo se está analizando, y algunas URLs son de un solo uso. Por eso no se resuelven solas a menos que lo actives. Las peticiones salen desde la IP de Cloudflare, no desde la tuya.

### Desplegar el Worker

Requiere una cuenta de Cloudflare (el plan gratuito sobra) con la zona del dominio en Cloudflare.

```bash
cd worker
npx wrangler login
npx wrangler deploy
```

[`worker/wrangler.toml`](worker/wrangler.toml) publica el Worker en `redirects.sogra.es` (Wrangler crea el DNS y el certificado) y solo acepta peticiones del navegador desde los orígenes de `ALLOWED_ORIGINS`. Cambia ambos si usas otro dominio.

Prueba rápida:

```bash
curl "https://redirects.sogra.es/?url=http://github.com"
```

## Enriquecimiento de IPs con IPinfo

Las IPs públicas se consultan en [IPinfo Lite](https://ipinfo.io/developers/lite-api), que es gratuito, y se muestra **ASN, organización (`as_name`) y país** junto a cada IP.

1. Crea una cuenta gratuita en <https://ipinfo.io/signup> y copia tu token.
2. En la web, pulsa el engranaje ⚙ (arriba a la derecha) y pega el token.

El token **se guarda solo en el `localStorage` de tu navegador**; no está en el código ni en el repositorio. Las respuestas se cachean 7 días en el navegador para no gastar peticiones (botón *Vaciar caché* en ajustes).

Petición equivalente:

```bash
curl -H "Authorization: Bearer $IPINFO_TOKEN" https://api.ipinfo.io/lite/8.8.8.8
```

```json
{
  "ip": "8.8.8.8",
  "asn": "AS15169",
  "as_name": "Google LLC",
  "as_domain": "google.com",
  "country_code": "US",
  "country": "United States",
  "continent_code": "NA",
  "continent": "North America"
}
```

Desde el navegador se usa `?token=` en lugar de la cabecera `Authorization` para evitar la petición *preflight* de CORS.

## Privacidad

- El `.eml` se lee con la File API y se analiza en JavaScript local. No hay backend.
- Lo único que sale del navegador son:
  - las **IPs públicas** hacia `api.ipinfo.io`, solo si has configurado un token (desactivable en ajustes);
  - las **URLs** hacia tu Worker de redirecciones, solo cuando pulsas *Seguir redirecciones* (o si activas el modo automático). Las de la lista blanca nunca se envían.

## Despliegue en GitHub Pages

No hay paso de build. En el repositorio: **Settings → Pages → Build and deployment → Source: Deploy from a branch**, rama `main`, carpeta `/ (root)`. Quedará en `https://<usuario>.github.io/headhunter/`.

El fichero `.nojekyll` evita que Jekyll procese el sitio.

## Desarrollo local

Los módulos ES necesitan servirse por HTTP (no funcionan con `file://`). Cualquier servidor estático vale:

```bash
npx serve .
```

```bash
python -m http.server 8000
```

## Estructura

```
index.html        Página única
css/styles.css    Estilos (tema oscuro, glassmorphism)
js/app.js         Interfaz: carga, render, selección, portapapeles, ajustes
js/eml.js         Parser MIME/EML (multipart, base64, quoted-printable, RFC 2047/2231, message/rfc822)
js/ioc.js         Extracción y clasificación de IOC, defang/refang, ámbito de IPs, dominio registrable
js/hash.js        MD5 (implementación propia) + SHA1/SHA256 (Web Crypto)
js/ipinfo.js      Cliente de IPinfo Lite con caché y concurrencia limitada
js/unwrap.js      Desenvuelve URLs reescritas (SafeLinks, Proofpoint, ?url=…) sin visitarlas
js/redirects.js   Cliente del Worker de redirecciones
js/whitelist.js   Reglas de lista blanca (dominio, @dominio, CIDR, regex…)
whitelist.txt     Lista blanca compartida del sitio
worker/           Cloudflare Worker que sigue redirecciones
samples/          Correo de ejemplo
```

## Limitaciones conocidas

- La detección de dominios en **texto libre** usa una lista de TLDs habituales y descarta TLDs que coinciden con extensiones de fichero (`.zip`, `.mov`, `.sh`…). En contextos estructurados (URLs, emails, `Received`, DKIM…) se acepta cualquier TLD.
- El dominio registrable se calcula con una lista reducida de sufijos públicos multinivel (`co.uk`, `com.br`, `github.io`…), no con la Public Suffix List completa.
- No se descomprimen adjuntos (`.zip`, `winmail.dat`): se hashea el contenedor.
