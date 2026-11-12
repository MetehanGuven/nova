# Manuel karar döngüsü 96

Mevcut motorun `research.manual_lab` modülü; yeni framework/provider yok.
Yalnız elle ChatGPT'ye aktarılan sentetik danışman önerileri ve kayıt açma.
Üretim döngüsüne/router'a bağlanmaz; `ProposalValidator` yetkileri genişlemez.
Var olan `default_lab_registry`, F3 riskleri, `ToolRequest` ve
`validate_tool_request` kullanılır. Runner, executor, readiness/VM, ağ veya model
çağrısı yoktur. Risk/onay metadata'sı korunur; teknik kabul yürütme izni değildir.

Üç senaryo `inputs.json` içindedir. Açılmamış sonuçlar `recordings.json`,
beklenti ve anlam ölçütleri `expectations.json` içindedir; bunları ChatGPT'ye
aktarmayın. Export yalnız ilk gözlemleri, önceki tavsiyeleri ve seçilen kartların
sonuçlarını içerir. Şema/system/kayıtlar kodla birlikte manifest ile dondurulur.
Sabit bir araç sırası yoktur; bazı kartlar aynı belirsizliği farklı kanıtla çözebilir.
En fazla üç farklı kayıt açılır, dördüncü yanıt terminal olmalıdır.

İlk L01 oturumu `docs/MANUAL_LAB_96_L01_START.json` içinde, kopyalanacak ilk
blok `docs/MANUAL_LAB_96_L01_START.txt` içindedir. Henüz model sonucu yoktur.
Yeni geçici sohbete yalnız TXT içeriğini yapıştırın; dönen JSON'u olduğu gibi
yerel bir dosyaya kaydedin. Örneğin sonraki yerel adımlar:

```sh
.venv/bin/python -m tools.manual_lab_96 accept docs/MANUAL_LAB_96_L01_START.json response.json --out turn1.json
.venv/bin/python -m tools.manual_lab_96 export turn1.json
```

Export edilen güncel bloğu aynı manuel sohbete aktarın. STOP/REQUEST_DETAILS
sonrasında export kapanır. Diğer senaryolara ayrı geçici sohbetle başlayın:

```sh
.venv/bin/python -m tools.manual_lab_96 start L02 --out l02-start.json
.venv/bin/python -m tools.manual_lab_96 export l02-start.json
```

Dosyalar `x` modunda yazılır; mevcut kullanıcı dosyasının üstüne yazılmaz.
Ham yanıt, teknik kabul, durum hash'i ve açılan kart geçmişi saklanır.
Yanlış şema, görünmemiş kanıt ID'si, bilinmeyen/tekrarlanan kart, yeni parametre,
komut veya eski durum reddedilir. Otomatik düzeltme/yeniden deneme yoktur.
Bir teknik ret halinde ham yanıt dosyası korunur; düzeltip başarılı çıktı sayılmaz.
Yerel dosyalar operatör denetimindedir: hash bağları dosya imzası veya bağımsız
sunucu doğrulaması değildir; elle silinen oturuma karşı global tekrar kotası yoktur.

**Anlam incelemesi ayrı ve BEKLİYOR:** Hipotez/gerekçe doğruluğu, bilgi kazancı,
destekleme/çürütme koşulları, yeni kanıtla güncelleme, gereksiz gözlem, gerçek
eksikte çekimserlik ve zamanında durma ayrı değerlendirilir. Teknik doğrulayıcı
serbest metnin doğruluğunu kanıtlamaz. Kritik uydurma gözlem veya ters kural
yorumunda manuel deneyi durdurun; beklentiyi çıktıya göre değiştirmeyin.
Beklenti/ölçüt yazarı Codex (AI); insan uzman incelemesi yapılmadı.

Referans95'in 12/12 AI puanlı sınırlı manuel sonucu korunur; insan uzman onayı
hâlâ bekler. Bu yeni aşama da elle aktarım olduğundan otonom çalışma, API
entegrasyonu, gerçek system rolü, model kimliği veya araç yürütmesi kanıtı
olamaz. Model/ayar ancak kullanıcı beyanıyla kaydedilebilir. Üretim modeli,
yetki, güvenlik kapıları, önceki dondurulmuş girdiler değiştirilmedi.

Hedefli doğrulama: `test_manual_lab_96.py` ve `test_tool_contract_adapter_28.py`:
**60 passed in 0.50s**. Bunlar sabit sahte önerilerle sözleşme testleridir;
model başarısı değildir. Ağ/subprocess/runner/boundary çağrıları yeni testlerde
yasaklanmıştır. Build, tam regresyon, indirme veya ücretli işlem yapılmadı.
