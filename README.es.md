# Webprobe (resumen en español)

*[Full README in English](README.md)*

**Webprobe es un escáner de vulnerabilidades web (DAST) para aplicaciones propias**, escrito en
Python. Rastrea el sitio (incluidas aplicaciones de una sola página, con Chromium sin interfaz),
prueba cada parámetro en busca de XSS, inyección SQL y redirecciones abiertas, revisa cabeceras,
cookies, CORS, formularios sin token CSRF y archivos expuestos, busca CVE de las librerías
JavaScript y de los lockfiles en [OSV](https://osv.dev) y genera informes HTML, Markdown, JSON
y SARIF. **[Ver un informe de ejemplo](https://webprobe-report.vercel.app).**

## Lo que lo diferencia

- **Alcance estricto.** Cada petición, incluidas las redirecciones y las del navegador, pasa por
  la misma verificación de alcance, límite de velocidad y presupuesto. Sin archivo de alcance solo
  toca `localhost` e IP privadas; un host público exige listarlo y `--i-have-permission`.
- **Evidencia antes que afirmaciones.** El XSS se confirma con un `alert()` que se ejecuta de
  verdad en Chromium; la inyección SQL booleana necesita dos pares consistentes.
- **Medido en CI.** Un laboratorio propio (Vulnlab) con una ruta vulnerable y una corregida por
  cada tipo de fallo: el CI falla si baja el recall del 100 % o aparece un solo falso positivo.
  Resultado actual: 23 de 23 en Vulnlab y 9 de 9 en OWASP Juice Shop, sin falsos positivos.
- **Pensado para pipelines.** Líneas base, supresiones con fecha de vencimiento, `--fail-on`,
  SARIF para GitHub code scanning y una GitHub Action.

## Prueba rápida

```bash
mkdir -p reports && export HOST_UID=$(id -u) HOST_GID=$(id -g)
docker compose up -d --wait vulnlab
docker compose run --rm webprobe scan http://vulnlab:8000
```

El informe queda en `reports/webprobe-report.html`.

## Qué aprendí

- Diseñar un control de seguridad central (una sola política de tráfico) en vez de verificaciones
  repartidas que se pueden saltar.
- Reducir falsos positivos con mediciones: rutas "gemelas" corregidas y umbrales de similitud
  documentados en [ADR](docs/adr/).
- Automatizar la calidad: 235 pruebas (regresión y pruebas de propiedades con Hypothesis),
  `mypy --strict`, CI con Python 3.11 a 3.13, Docker y benchmark reproducible.

## Uso responsable

Escanea solo sistemas propios o con **permiso por escrito**. Usa `--mode safe` en entornos
compartidos: solo envía GET, HEAD y OPTIONS.
