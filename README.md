# Command Injection · Generador de Bypasses

Herramienta web estática (HTML + CSS + JS, sin dependencias) para **generar y combinar bypasses de OS Command Injection** de forma cómoda. Todo se calcula en el navegador — no hay backend ni se envía nada a ningún servidor.

## Qué hace

- **Combinador**: escribes el comando y mezclas técnicas en vivo
  - Operador de encadenado (`;`, `%0a`, `&&`, `&`, `|`, `||`, `` ` ``, `$()`)
  - Bypass de espacios (`${IFS}`, `$IFS$9`, brace expansion, tab `%09`)
  - Bypass de `/` (`${PATH:0:1}`)
  - Ofuscación del nombre del comando (comillas, backslash, `$@`, `${z}`, case, caret, backtick, concat)
  - Encoders (base64 + here-string, `base64 -d | bash`, reverse, PowerShell `-EncodedCommand`)
  - URL-encode de salida (parcial, total `%xx`, doble)
- **Catálogo**: cada técnica por separado aplicada a tu comando, lista para copiar.
- **Character Shifter (`tr`)**: genera caracteres bloqueados desplazándolos en ASCII con `tr`, para un carácter o una cadena entera, con cualquier desplazamiento (`+N` / `-N`). Incluye tabla ASCII interactiva.
- **Encoders sueltos**: URL-encode/decode y base64 (incluido UTF-16LE para PowerShell).

Soporta tres shells objetivo: **Linux (bash/sh)**, **Windows (cmd.exe)** y **PowerShell**.

## Uso

Abre `index.html` en un navegador, o visita la GitHub Page.

## Aviso

Material para **pentesting autorizado, CTFs y estudio**. Úsalo solo en sistemas donde tengas permiso explícito.

## Estructura

```
index.html      # estructura
css/styles.css  # estilos
js/app.js       # generadores (todo el cálculo)
```
