# İlk Nova–OpenAI LAB koşusu: çevrimdışı inceleme

İncelenen özgün koşu: `/Users/metehanguven/.nova/openai-lab-runs/run-20261106-220635-9f499f6e`  
Bu not özgün `run.json`, `result.json`, SQLite veritabanı ve raporu değiştirmez. İnceleme çalışma ağacındaki kaynak kod ve koşu kayıtlarına dayanır.

Özgün dosyaların bu inceleme başındaki ve sonundaki SHA-256 değerleri aynı: `run.json` `828400ba7f97061e040536eeb668246cda37875c4beeb55ce2af3482f67f4382`; `result.json` `c15b8a8666c0caf46f745456557e8d28c0aa11d0ab9fd15789f720972e865f39`; rapor `7e7cb2ffe421e3a59248e644b3d7b5acd044843d35b4677221e15c73901b18da`.

## Kanıtlanan yürütme

- `ResearchWorker._run_local_browser` bu LAB tarayıcı görevi için `LoopConfig(max_iterations=3, ...)` kuruyor. Bu, çevrede ayarlanan `NOVA_MAX_ITERATIONS=8` değerinden bağımsızdır; bu yolda kullanılmıyor.
- Üç araştırma iterasyonu, iki OpenAI üretim çağrısı ve HTTP denemeleri farklı sayaçlardır. OpenAI yolu en çok iki AI danışmasına izin veriyor. Kaydedilmiş model çağrıları 2; hedef fikstüründeki gözlemler ise `/` (200), `/` (200), `/protected` (403).
- `/public` için ve `/protected` için ikinci bir hedef gözlemi yok. Program belgesi okumaları hedef fikstürü isteklerinden ayrıdır.
- İlk model turunda üç öneri aday olarak kabul edilmişti. Kayıtlı öneri soyunda root önerisi bir tamamlanmış deneye/gözleme bağlanıyor. `/protected` ve `/public` önerileri aday olarak kalmış; kendi öneri kimlikleri üzerinden yürütülmüş gözlem yok. Sonraki iki yinelenmiş öneri validator tarafından `duplicate` gerekçesiyle reddedilmiş.
- Kök yolun ikinci kez çalıştırılması modelin doğrudan HTTP eylemi seçmesi değildi: deterministik `ResearchDecision` aynı URL ve `observe.response` eylemi için farklı hipotez kimlikleri seçti. Döngüde denenenler hipotez kimliğiyle tutuluyordu; tamamlanmış aynı hedef/eylem başka hipotezden tekrar seçilebiliyordu. Kayıt, modelin bu tekrarın nedenini istediğini kanıtlamıyor.
- Üç iterasyon dolunca `/public` ve ikinci özel-yol kontrolü yapılmamış kaldı. Yerel auth-boundary değerlendirmesi `INCONCLUSIVE (initial_or_control_missing)` ve boş artifact listesi verdi. Gizli fikstür bilgisi bu değerlendirmeye eklenmedi.
- Kullanım kayıtları iki üretim yanıtı için 1605/316 ve 3539/257 girdi/çıktı tokeni ile sırasıyla $0.0071725 ve $0.0114175 tahmini maliyet bildiriyor. Toplam üretim tahmini $0.01859. Bu, sağlayıcı faturası değildir; metadata isteği ücreti ayrıca bilinmiyor.

## Kök neden ayrımı

| Belirti | Kanıtlanan neden | Kanıtlamadığı |
|---|---|---|
| `MAX_ITERATIONS` | Tarayıcı kampanya yolunda açıkça sabitlenmiş üç loop iterasyonu doldu. | Model çağrı tavanının dolduğunu göstermez; iki ayrı sınırdır. |
| `/` iki kez | Aynı canonical URL ve typed action farklı hipotez kimlikleriyle planlandı; scheduler tamamlanmış hedef/eylem çiftini genel olarak tekilleştirmiyordu. | Modelin bilinçli olarak aynı HTTP isteğini istediğini göstermez. |
| Aday `/public` ve ikinci `/protected` yok | İstek gözlemi yok; kabul edilmiş öneri yürütme değildir. Üç iterasyon bitişi ve sıradaki seçim kayıtları tamamlanmalarını göstermiyor. | Bu yolların denenip başarısız olduğunu göstermez. |
| Görev `FAILED`, session `RUNNING` | Normal loop dönüşünden sonra worker, campaign-task session'ını `SessionMachine` ile durdurmuyordu. Raporlayıcı da ölçütleri karşılamayan her koşuyu `FAILED` olarak etiketliyordu. | Teknik sağlayıcı hatası olduğunu göstermez; kaydedilmiş çağrılar normal döndü. |

Rapor metninde plan/izin sınırı gözlem gibi yazılmış, bulunmayan `/public` ve tekrarlı `/protected` işlemleri yapılmış gibi anlatılmıştı. Ayrı yeniden üretim adımları da koşu kaydıyla ayırt edilmemişti. İki çağrının kullanım/maliyeti raporun bir bölümünde varken başka bölümünde “ölçülmedi” denmişti. Bu, model kararından bağımsız rapor üretim kusurudur.

## Kod düzeltmeleri

- Scheduler tamamlanmış `(canonical URL, typed action)` çiftlerini farklı hipotez kimlikleri arasında da tekrar seçmiyor. Aynı URL'de farklı typed action ayrı kalıyor.
- Rapor, yetkilendirilmiş sınırları gerçek gözlemlerden ayırıyor; path sayıları yalnız kaydedilmiş observation satırlarından geliyor. Gözlenmeyen `/public` kontrolünün kullanıldığını yazmıyor. Yeniden üretim adımları açıkça “bu koşuda yapılmış işlem değildir” diye etiketleniyor.
- Model kullanım özeti `ai.call` kayıtlarından toplanıyor. Üretim token/maliyet ara toplamı gösteriliyor; metadata ücreti bilinmiyor ve fatura doğrulanmış sayılmıyor.
- Normal campaign worker dönüşü, yalnız çalışan `program.research_campaign` task'ı varsa mevcut `SessionMachine.stop(Actor.SYSTEM)` yoluyla session'ı kapatıyor. Acil durdurma latch'i öncelikli kalıyor. Ölçütleri tamamlamadan `MAX_ITERATIONS`/bütçe ile biten koşu `INCOMPLETE`; teknik hata `FAILED`; acil/operasyonel kesilme `INTERRUPTED`; yalnız tüm task ölçütleri karşılanınca `COMPLETED`.
- Üç iterasyon, iki model çağrısı, token tavanları ve maliyet tavanı değiştirilmedi.

## Kısa düzeltilmiş rapor örneği

Makinece üretilmiş, doğrulanmış bulgu yok. Bu koşu `MAX_ITERATIONS` nedeniyle eksik kaldı: iki model üretim çağrısı, üç hedef gözlemi (`/` 200, `/` 200, `/protected` 403); `/public` ve bağımsız ikinci `/protected` kontrolü kaydedilmedi. Kabul edilmiş aday, yürütülmüş istek değildir. Hedef/eylem tekrarı birden fazla hipotez kimliğinden seçilebildi. Üretim kullanımı 5144 girdi ve 573 çıktı tokenidir; bildirilen üretim maliyeti tahmini $0.01859, metadata ücreti bilinmiyor ve fatura doğrulanmadı. Düzeltilmiş mantık altında bu, teknik çökme değil `INCOMPLETE` olur ve campaign session `STOPPED` ile kapanır. Özgün kayıtlar bu düzeltmeyle geriye dönük değiştirilmedi.

## Sınırlı testler

- Yeni hedefli regresyonlar: scheduler aynı tamamlanmış hedef/eylemi farklı hipotez kimliğinden tekrarlamıyor; normal campaign dönüşü session'ı kapatıyor; emergency-stop korunuyor; `INCOMPLETE`/`FAILED`/`INTERRUPTED`/`COMPLETED` ayrımı; rapor yalnız kayıtlı yolları ve kullanım toplamını içeriyor.
- Rapor/kapanış testleri ve yeni regresyonlar: 15 geçti.
- Scheduler ve çok-adımlı eylem testleri: 51 geçti.
- Mevcut fake-provider + gerçek loopback fixture terminal kabulü: 1 geçti.
- Gerçek API çağrısı veya dış hedef isteği yapılmadı. İnsan uzman incelemesi yapılmadı.

## Dar koşu tamamlanabilirliği — çevrimdışı prova

- Tekrar kimliği artık yalnız hipotez kimliğine dayanmaz: session, canonical hedef (query korunur), typed action, HTTP yöntemi ve mevcutsa parametrelerdeki hesap/kimlik doğrulama/nesne/durum referansları birlikte değerlendirilir. Ham kimlik bilgileri tekrar anahtarına alınmaz. Aynı bağlam başka hipotez kimliğiyle sunulsa da bastırılır; bilinen yöntem/hesap/oturum/durum farkı varsa bastırılmaz.
- Yerel auth-boundary akışında en küçük ResearchLoop tavanı 3 iterasyondur: landing `/`, ilk `/protected` ve `/public` kontrolü. Mevcut `validate_owned_auth_boundary` loop sonrasında ikinci `/protected` isteğini yeni Experiment ve clearance ile, aynı execution gate'lerinden geçirerek yapar; bu dördüncü hedef isteği loop iterasyonu veya ek model danışması değildir.
- Fake provider + gerçek owned loopback fixture kabul testi tam olarak `/` 1, `/public` 1, `/protected` 2 hedef isteğini kaydetti; `/excluded` isteği yoktu. İki model yanıt slotu kullanıldı. Model önerilerinin kabulü tek başına yürütme sayılmadı; test gerçek fixture hit sayısını doğruladı. Bu yalnız akış provasıdır, gerçek model başarısı değildir.
- Çağrı sınırları değişmedi: en çok 2 üretim çağrısı, çağrı başına 12.000 girdi / düşünme dahil 25.000 çıktı tokeni ve 120 saniye istek zaman aşımı. İki istek için azami üretim rezervi $0,56; token-sayım metadata ücreti bilinmiyor ve sağlayıcı faturası değildir. 240 saniye iki üretim HTTP zaman aşımının toplamıdır; ayrıca uçtan uca toplam duvar saati tavanı tanımlı değildir.
- Hedefli doğrulamalar: `test_openai_lab_completion.py` 6 geçti; scheduler/çok-adımlı/auth-boundary paketi 57 geçti, 11 atlandı; gerçek local fixture üzerinde fake-provider CLI kabulü 1 geçti; değişen Python dosyalarının `py_compile` kontrolü geçti. Gerçek OpenAI veya dış hedef çağrısı yapılmadı.
- Bir sonraki canlı koşu yalnız bu aynı fixed local fixture için düşünülebilir. Üç iterasyonluk keşif ve sonrasındaki bağımsız validator tekrarı uygulanmış; ancak canlı modelin aynı yolları seçeceği garanti edilmez. Tekrar sınırı artık önerileri/düşünceleri değil, yürütülebilir işlem bağlamını karşılaştırır.
