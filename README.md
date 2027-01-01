<p align="center">
  <a href="https://ag.tavardt.com/it/">
    <img src="https://ag.tavardt.com/assets/img/tavardt-banner.png" alt="TAVARDT" width="1024" />
  </a>
</p>

# Auditor File Esposti & GDPR Art. 33 & Garante

[![CI](https://github.com/TAVARDT-Italia/scansione-file-esposti-garante/actions/workflows/ci.yml/badge.svg)](https://github.com/TAVARDT-Italia/scansione-file-esposti-garante/actions/workflows/ci.yml)
[![TAVARDT Diagnostica Web](https://img.shields.io/badge/TAVARDT-Diagnostica%20Web-1e00ff.svg)](https://tools.tavardt.com/it/scansione-file-esposti/)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Articolo 33 del GDPR (notifica di violazione dei dati al Garante Privacy entro 72 ore) e igiene perimetrale ACN in Italia.

***

## 1. Percorsi Critici e Filtro Anti-Falsi-Positivi

A differenza degli scanner che controllano solo HTTP 200, questo auditor verifica le firme del contenuto (`.env`, `.git/HEAD`, `.sql`, `.json`, `.aws/credentials`) e scarta le pagine HTML soft-404.

***

## 2. Avvio Rapido (CLI Zero Dipendenze)

```bash
python scanner.py https://tuo-sito.it
python scanner.py https://tuo-sito.it --markdown --strict
```

```text
============================================================================
  TAVARDT: Scanner File Esposti & GDPR Art. 33 & Garante
============================================================================
  Obiettivo: https://tuo-sito.it
  Punteggio:  [####################] 100/100 (Voto A+)
  Stato: SICURO (>= 80)
============================================================================
```

***

## 3. Automazione GitHub Actions (CI/CD)

```yaml
name: Exposed Files Audit
on: [push, pull_request]

jobs:
  exposed-files:
    runs-on: ubuntu-latest
    steps:
      - uses: TAVARDT-Italia/scansione-file-esposti-garante@v1
        with:
          target: https://tuo-sito.it
          strict: "true"
          format: "markdown"
```

***

## 4. Test Automatizzati

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

***

## 5. Domande Frequenti (FAQ Legale e Tecnica)

### 1. Come previene data breach notificabili al Garante Privacy (GDPR Art. 33)?

L’Art. 33 del GDPR impone la notifica al Garante entro 72 ore dalla scoperta di una violazione. Individuare file `.env`, `.git` o dump `.sql` pubblici prima del rilascio evita esposizioni critiche.

### 2. Come vengono filtrati i falsi positivi soft-404 (HTTP 200)?

Lo scanner verifica le firme reali del contenuto ed esclude le pagine HTML generiche di errore.

### 3. Cosa fare se viene rilevato un file `.env` o `.aws/credentials`?

Rimuovere subito il file o bloccare l’accesso tramite web server/WAF e ruotare tutte le chiavi e credenziali.

### 4. È possibile bloccare i deploy su GitHub Actions in caso di esposizione?

Sì, impostando `strict: "true"` nella GitHub Action.

### 5. La scansione è invasiva per i server in produzione?

No, esegue solo 12 richieste HTTP GET di sola lettura su percorsi noti.

***

## Link Utili

* **Scanner Web Gratuito:** https://tools.tavardt.com/it/scansione-file-esposti/
* **Portale Aziendale:** https://ag.tavardt.com/it/
* **Contatto Tecnico:** https://ag.tavardt.com/it/contatto/

***

## Licenza

Distribuito con Licenza MIT. Vedi [LICENSE](LICENSE).

© 2027 TAVARDT. Tutti i diritti riservati.
