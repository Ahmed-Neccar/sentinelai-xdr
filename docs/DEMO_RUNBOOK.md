# SentinelAI XDR — Demo Runbook

**EN** · The first demo uses only the labelled synthetic sample in an isolated lab. Live collection, network scans, provider connections and real response actions are outside the demo and controlled pilot.

**TR** · İlk demoda izole laboratuvarda yalnızca sentetik olarak işaretlenmiş örnek kullanılır. Canlı veri toplama, ağ taraması, sağlayıcı bağlantıları ve gerçek müdahaleler demo ve kontrollü pilot kapsamı dışındadır.

## 1. Start the application

From PowerShell in the project folder:

```powershell
docker compose up --build -d
```

Open `http://127.0.0.1:8080`. Keep Docker Desktop running. If startup fails, check `docker compose ps` and [`TROUBLESHOOTING.md`](TROUBLESHOOTING.md).

**First sign-in.** The [local setup](../README.md#quick-start-local-lab) uses organization `default` and a bootstrap administrator. Check your assigned account’s organization slug and role. Stop if either differs from your assignment. Analysts review available cases in **Cases**. Auditors review only records they can view.

**İlk oturum.** İlk kurulumda yönetici hesabı için kuruluş kodu `default` olur. Size ayrılan hesabın kuruluş kodunu ve rolünü kontrol edin. Biri bile beklediğinizden farklıysa durun. Analistler **Vakalar** ekranında kendilerine açık vakaları, denetçiler yalnızca görme yetkileri olan kayıtları inceler.

## 2. Review the synthetic sample / Sentetik örneği inceleme

**EN** · If `data/samples/auth_and_network_synthetic.json` is already loaded, start in **Events**. Otherwise, the authorized operator imports it under **Ingestion** as **Generic JSON**. The sample uses example addresses and fixed timestamps. An old date in **Hosts** alone does not indicate an outage.

**TR** · `data/samples/auth_and_network_synthetic.json` yüklüyse **Olaylar** ekranından başlayın. Aksi halde yetkili operatör örneği **Veri alımı** ekranında **Generic JSON** biçiminde içe aktarır. Örnekte temsili adresler ve sabit zaman damgaları kullanılır. **Hosts** ekranındaki eski bir tarih tek başına kesinti göstermez.

## 3. Interpret a finding / Bulguyu yorumlama

**EN** · If **Detections** shows a match for repeated authentication or distinct ports, review the sample events behind it. If a case is linked, review it in **Cases**. A finding requires a matching enabled rule.

**TR** · **Tespitler** ekranında tekrarlanan kimlik doğrulama denemeleri veya farklı portlarla ilgili bir eşleşme varsa dayandığı örnek olayları inceleyin. Bağlı vaka varsa **Vakalar** ekranında gözden geçirin. Bulgu için etkin bir kuralın eşleşmesi gerekir.

## What to say

> **EN** · This match shows how a lab rule responded to synthetic events. It proves neither a real compromise nor live monitoring coverage. A proposal or approval alone does not establish a simulation outcome.
>
> **TR** · Bu eşleşme, laboratuvar kuralının sentetik olaylara verdiği yanıtı gösterir. Gerçek bir ihlali veya canlı izleme kapsamını kanıtlamaz. Öneri ya da onay tek başına simülasyonun sonucunu göstermez.

## Outside the demo and pilot / Demo ve pilot kapsamı dışında

The [Windows sensor](../sensor/README.md) requires separate authorization for the devices and networks monitored. Live capture through the app requires a local controller and no concurrent manual sensor session. Passive capture is limited to the selected adapter and enabled Windows audit sources. Windows sign-in and process collection stay off unless explicitly requested with the required audit policies enabled. Recent events are not heartbeats, and a heartbeat cannot prove traffic coverage.

Automatic response, full endpoint detection, whole-LAN visibility, and commercial production readiness are not implemented. The three real actions (IP block, host isolation, local account disable) only happen after a proposal, approval by a different administrator, and an opt-in on the sensor computer.
