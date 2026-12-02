# WinForensicTriage 1.1.0
Copyright (c) 2026 Antonio Broi
EUPL-1.2


Tool portable per il censimento documentato di sistemi Windows durante un'attività autorizzata. Non installa componenti e non apre i documenti individuati.

## Funzioni

- inventario di dischi fisici, volumi, partizioni, USB, lettere e punti di montaggio;
- identificazione del computer tramite produttore, modello, UUID, seriale BIOS, scheda madre, MachineGuid, SID e Product ID;
- hostname, FQDN, dominio/workgroup, ruolo nel dominio e verifica del canale sicuro;
- inventario di interfacce, MAC address, IPv4/IPv6, gateway, DNS, DHCP e profili di rete;
- inventario delle unità di rete e delle mappature correnti;
- esportazione testuale delle chiavi `USBSTOR`, `MountedDevices`, `HKCU\Network` e `MountPoints2`;
- censimento di Recent, collegamenti `.lnk` e Jump List di tutti i profili accessibili;
- ricerca configurabile di PDF, e-book e archivi fumetto;
- hash SHA-256 dei file candidati, senza aprirli con applicazioni associate;
- report HTML, CSV e JSON;
- log UTC delle operazioni e delle interrogazioni eseguite;
- manifest SHA-256 dell'intero fascicolo e verifica indipendente.

## Avvio rapido

1. Copiare l'intera cartella su un supporto dedicato.
2. Se possibile, documentare e rendere protetto da scrittura il supporto sorgente secondo la procedura del reparto.
3. Aprire un Prompt dei comandi come amministratore.
4. Eseguire `Avvia_Caso_Esempio.bat`.
5. Inserire identificativo del caso e operatore.
6. Copiare la cartella di sessione prodotta da `Acquisizioni` sul supporto di destinazione e annotare il valore in `FINAL_SHA256.txt`.

Avvio esplicito:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\WinForensicTriage.ps1 `
  -CaseId "PROC-2026-001" -Operator "Operatore 01" -OutputRoot "E:\Acquisizioni"
```

Scansione completa:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\WinForensicTriage.ps1 `
  -CaseId "PROC-2026-001" -Operator "Operatore 01" -OutputRoot "E:\Acquisizioni" -FullScan
```

Le unità di rete sono escluse per impostazione predefinita. Per includerle aggiungere `-IncludeNetwork`, solo se rientrano nel perimetro autorizzato.

Per evitare l'hash dei file candidati, ad esempio in una prima ricognizione molto rapida, aggiungere `-NoFileHash`. Il fascicolo prodotto viene comunque protetto dal manifest finale.

## Modalità standard e completa

La modalità standard cerca le estensioni configurate nelle cartelle Desktop, Documents e Downloads di tutti i profili accessibili, oltre ai target esistenti dei collegamenti recenti.

`-FullScan` ricerca ricorsivamente sui dischi locali e rimovibili. Può richiedere molto tempo e generare accessi in lettura estesi. Le condivisioni di rete vengono incluse solo insieme a `-IncludeNetwork`.

## Verifica

Su un'altra macchina Windows:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Verify-Acquisition.ps1 `
  -SessionPath "E:\Acquisizioni\PROC-2026-001_..."
```

Esito `MANIFEST_VALID=True` conferma che il manifest corrisponde al valore conservato in `FINAL_SHA256.txt`. `OK` significa che ogni file elencato mantiene lo stesso SHA-256. Manifest non valido, `ALTERED` o `MISSING` producono exit code 2.

## Struttura del fascicolo

```text
<caso>_<UTC>_<sessione>/
  activity.log
  errors.log
  report.html
  manifest-sha256.txt
  FINAL_SHA256.txt
  data/*.csv
  data/*.json
  raw/*.txt
```

## Limiti forensi

Il tool migliora tracciabilità e riproducibilità, ma non sostituisce:

- titolo autorizzativo e rispetto del perimetro;
- verbale, fotografie, identificazione dei presenti e catena di custodia;
- write blocker e acquisizione bit-stream quando necessari;
- validazione interna, controllo del codice e firma digitale della release;
- interpretazione tecnica degli artefatti;
- strumenti dedicati per parsing completo di LNK e Jump List.

Una scansione live altera inevitabilmente lo stato volatile e può aggiornare metadati o log del sistema. Il programma non esegue copie dei documenti candidati e non dichiara che un file costituisca una violazione: registra presenza, percorso, metadati e hash per la successiva valutazione.

I profili speciali di Windows, come `systemprofile`, `LocalService` e `NetworkService`, vengono esclusi dalla ricerca documentale. Eventuali cartelle non accessibili vengono annotate come `WARN/SKIPPED` nel log senza interrompere l'attività né mostrare ripetuti errori `Accesso negato`.

## Riproducibilità della release

Prima dell'impiego operativo:

```powershell
Get-FileHash .\WinForensicTriage.ps1 -Algorithm SHA256
Get-AuthenticodeSignature .\WinForensicTriage.ps1
```

Conservare il sorgente esatto utilizzato, il relativo hash, la versione di PowerShell/Windows e una copia del fascicolo su supporto conforme alla procedura adottata.

