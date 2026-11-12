# Fake-provider loopback provasının işlem ve kanıt izi

Bu not, 2026-11-07 tarihli sahte sağlayıcı + owned loopback CLI kabul testinin geçici sonucunu inceler. Run kimliği `run-20261107-001354-ba169b9a`; sonuç `COMPLETED`, session `STOPPED`, iki fake üretim yanıtı ve dört target hit. Bu bir model değerlendirmesi değildir. Testin `result.json` ve SQLite veritabanı salt okunur incelendi. Özgün 6 Kasım OpenAI run dizini ve raporu değiştirilmedi.

## Dört hedef isteğinin kaynağı

| # | Hedef / sonuç | Planlama ve yürütme kaynağı | Kayıt bağlantısı |
|---:|---|---|---|
| 1 | `GET /` → 200 | Başlangıç saldırı yüzeyinden gelen deterministik hipotezi ResearchLoop scheduler seçti. Bu hedef için model proposal kaydı yok. | Experiment `e295135a-4e68-512c-8777-2b457166147d` → observation `7f584180-af9d-5d3b-a10a-25c008bb7eb8` → Evidence `bea11a46-9f83-5305-8618-77e7ba16d214`. Scheduler audit: hypothesis `39b84961-2610-56ea-b686-7e662357bf6f`, lane `hypothesis`, `from_attack_surface`. |
| 2 | İlk `GET /protected` → 403 | Scheduler, başlangıç yüzeyinden gelen **başka** hipotezi seçti. Model de `/protected` için bir öneri vermiş ve aday olarak kabul edilmişti; fakat seçilen scheduler hipotezi, model önerisinin hipotez kimliği değildi. Bu nedenle model önerisinin kendisi doğrudan yürütülmedi. | Scheduler Experiment `1df08182-b854-5359-9cfc-f71156b08222` → observation `366339c3-88d0-50a4-9039-51889d105f8b` → Evidence `05a43bb5-041e-58a2-86a3-28d26f10a0a9`. Model candidate hypothesis `d91c00c3-967c-5253-894a-b4861c46c781` için eşleşen experiment yok. Aynı hedef/action gözlemi model önerisinin seçimi tetiklediğini kanıtlamaz. |
| 3 | `GET /public` → 200 | Modelin `/public` önerisi validator tarafından kabul edildi; scheduler aynı hypothesis kimliğini seçti ve mevcut execution gate’lerinden geçirdi. Model önerisi → kabul edilmiş aday → scheduler seçimi → yürütme bağlantısı doğrudan kayıtta. | Model proposal `d0c3c37a14597f101974198f`, hypothesis `2bb74d69-e340-5bc8-8cc7-9825aa653a36` → Experiment `d3b0e994-ad65-582a-a630-ad5a296e3708` → observation `c36f8817-074c-55ba-8858-57543966ec34` → Evidence `02b640ab-0d76-59ef-9e52-61b78e65aa50`. |
| 4 | Bağımsız `GET /protected` → 403 | Loop tamamlandıktan sonra `validate_owned_auth_boundary` yeni hypothesis/experiment/clearance ile kendi doğrulama isteğini yaptı. Bu model önerisi veya ResearchLoop scheduler eylemi değildi. | Validator hypothesis `7567f9d7-300e-5565-968d-39e66cb0153c` → Experiment `36a72a3c-a3c1-5545-be7b-3a1b5ca0d051` → observation `4d64e01c-b715-5252-b74e-67d62925286e` → HTTP artifact `51f8c3f5-17c1-52a4-8868-47293b08738f`. Validator assessment `NO_FINDING`, reason `anonymous_private_record_not_exposed`. |

## Evidence ayrımı ve rapor düzeltmesi

`result.json` içindeki üç Evidence ID ilk üç loop observation'a çözülüyor:

- `bea11a46-9f83-5305-8618-77e7ba16d214` → observation `7f584180-af9d-5d3b-a10a-25c008bb7eb8` → `/`.
- `05a43bb5-041e-58a2-86a3-28d26f10a0a9` → observation `366339c3-88d0-50a4-9039-51889d105f8b` → ilk `/protected`.
- `02b640ab-0d76-59ef-9e52-61b78e65aa50` → observation `c36f8817-074c-55ba-8858-57543966ec34` → `/public`.

Dördüncü istek eksik veya kaybolmuş değil: Experiment, observation ve HTTP artifact kaydı var; sonucu `no_difference`/403. Ayrı Evidence oluşmamasının nedeni validator'ın sabit (fixed) fixture için `NO_FINDING` dalında dönmesi ve yalnız doğrulanmış exposed bulgu yolunda `EvidenceStore` oluşturmasıdır. Assessment kaydı üç artifact ID'sini içeriyor (`1bc77623-7b98-5113-9981-f58ccc834e62`, `51f8c3f5-17c1-52a4-8868-47293b08738f`, `69597630-32c3-5cce-9578-e1bbcb1ce749`); bu assessment'ta `evidence_ids=[]` ve `finding_id=null`. Bu, negatif kontrol gözleminin Evidence nesnesine yükseltilmediği tasarım davranışıdır.

İlk yazılmış geçici test raporu, kabul edilmiş `/protected` model adayını “yürütülmemiş” diye gösteriyor ancak aynı hedef/action'ın scheduler tarafından ayrı hypothesis ile işlendiğini açıklamıyordu. Rapor üretim kodu artık iki durumu ayırıyor: proposal'ın kendi hypothesis ID'sinde yürütme yok; aynı target/action scheduler veya bağımsız validator altında görülmüşse kaynak ve observation/evidence ID'leri ayrıca listeleniyor. Bu örtüşme modelin yürütmeye neden olduğunu göstermez. Düzeltme, `test_openai_lab_completion.py` içindeki regresyonla doğrulandı; eski geçici rapor dosyası ve özgün run değiştirilmedi.

## Sonuç sınırı

Sahte model iki öneri verdi: biri (`/public`) aynı proposal hypothesis'iyle yürütüldü; diğeri (`/protected`) yalnız aynı hedef/action düzeyinde scheduler gözlemiyle örtüştü. İlk `/` deterministik başlangıç yüzeyinden geldi; son `/protected` bağımsız validator'a aitti. Dolayısıyla prova yalnız entegrasyon ve kayıt akışını doğrular; gerçek model katkısını veya Nova'nın araştırma yeterliliğini ölçmez. `COMPLETED` task durumu burada yalnız görev yaşam döngüsüdür; validator sonucu `NO_FINDING` ve doğrulanmış zafiyet yoktur.
