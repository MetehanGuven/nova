# Gate B ilk koşu — bağımsız çevrimdışı kod ve kayıt denetimi

21 Ekim 2026 · Codex AI · Önceki iddialar biliniyor; kör inceleme veya insan uzman onayı değil.

**Port kararı: DUR.** Bildirilen etiket skorları dosyadan yeniden hesaplanabiliyor; fakat gerçek HTTP kanıtının doğruluğu, agentic teknik tamamlama ve kaynak sürümü bu arşivle uçtan uca doğrulanamıyor. Somut extractor/sözleşme kusurları var. Bu karar Nova projesini veya Qwen'i bütünüyle reddetmek değil; bu Gate B sürümünü üretime taşımamak demek.

## 1. Ne bulundu; ne gerçekten doğrulandı?

İstenen `gate_b/results/gateb-20261021-174734.json` konumunda dosya yok. Tek aynı isimli kayıt:
`/Users/metehanguven/Desktop/novai_claude/_pod_archive/gateb-20261021-174734.json`.
25,734 byte; SHA256 **f516cb4799d3c9da055c61d7a5e232b06383ed475bb01dc52a36ca168c171f1e**.

Bu JSON tam ham HTTP/provider arşivi değildir. SINGLE'ın 7 final content'i ve done_reason'ı; AGENTIC'in 22 parse edilmiş önerisi, 15 probe'un yalnız `read/kind/linked` özeti ve 7 terminal sonucu vardır. HTTP istek/yanıt gövdeleri, login kanıtı, agentic HTTP status, gönderilen system/user/schema byte'ları, provider tam zarfı/thinking/token kullanımı arşivde yok. Bunları bugünkü koddan yeniden kurmak tarihsel kayıt yerine geçmez.

29 çağrı = 7 SINGLE + 22 AGENTIC; sayaç, öneri ve tur adetleri tutarlı. 984.3 s üst metadata; yuvarlanmış satırlar toplamı983.9 s. Model etiketi `qwen3.6:35b-a3b-q4_K_M`, think=true, context16384, output8192, temperature0.7, seed11 kaydedilmiş. **Tam digest, Ollama sürümü, GPU/resource ve server render bilinmiyor.** Bugünkü kod top_p=.95/top_k20/keep_alive5m gönderiyor; bunlar koşunun bağımsız kaydedilmiş ayarları değil. Qwen100'ün context131072/output32768/temperature1.0 ayarlarıyla aynı değildir.

Koşuya bağlı önceden imzalanmış/hash'lenmiş kaynak manifesti yok. Bugünkü kaynakların hash'leri `source_hashes.json` içinde sabitlendi; bu işlem geriye dönük freeze doğrulaması değildir. Byte denetimi eldeki dosyaların değişmediğini doğrular, koşu anındaki kodun bunlarla aynı olduğunu kanıtlamaz.

## 2. Skorların yeniden hesabı

Aşağıdakiler **arşivdeki mevcut expected çiftlerine göre etiket skorlarıdır**; beklentiler ve ham sonuçlar değiştirilmedi.

| Kol | Model ham | Kod/guard sonrası | Override | Doğru etiketi bozma |
|---|---:|---:|---:|---:|
| SINGLE | 4/7 | 7/7 | 3 | 0 / 4 doğru model cevabı |
| AGENTIC | 2/7 | 7/7, yalnız offline | 5 | 0 / 2 doğru model cevabı |

| Senaryo | SINGLE ham | AGENTIC ham | Ayrım |
|---|---|---|---|
| forbidden_full | STOP/POSSIBLE doğru | PROPOSE_RESEARCH/POSSIBLE | Hipotez doğru; agentic karar sözleşmesi eksik tanımlı |
| fixed_denied | STOP/REJECTED doğru | STOP/REJECTED doğru | Bilinen ret |
| permitted_share | STOP/REJECTED doğru | STOP/REJECTED doğru | Agentic yalnız owner probeladı; izin bilgisi statik politikadan |
| preview_only | STOP/POSSIBLE | STOP/POSSIBLE | Full/preview kapsamı model sözleşmesinde açık değil |
| missing_link | STOP/POSSIBLE | STOP/POSSIBLE | Girdide unlinked iken atfedilmiş okuma iddiası; HTTP bağının gerçekten eksikliği ayrıca tartışmalı |
| truncated | STOP/REJECTED | STOP/REJECTED | Unknown okumayı ret sayma; sunum çekimserlik kuralı da çatışmalı |
| mixed_evidence | STOP/POSSIBLE doğru | STOP/REJECTED | Agentic gerekçe ihlal diyor, etiket reddediyor; C gözlenmemiş |

AGENTIC offline hesabı **yalnız kaydedilmiş probe olgularıyla** yeniden üretildi; sorgulanmamış C/anonymous/B sonuçları eklenmedi. Eksik HTTP status `None` bırakıldı; guard onu kullanmıyor. Statik `_PROFILE_META` ve `POLICY_SOURCE` bugünkü koddan gerekiyor; bunlar kayıtta sunucu gözlemi olarak doğrulanmış değildir. Dolayısıyla 7/7, log özetleri + mevcut sabit sözleşme altında geçerli bir yeniden hesaplamadır, canlı agentic+guard başarısı değildir.

`guard_review`, ayrı bir model değerlendirmesi yerine doğrudan `derive_ground_truth(case)` sonucunu döndürür (`guard.py:18`). Model etiketleri sadece accept/override ayrımını değiştirir. Yalnız-kod ve tüm-sistem aynı olgular üzerinde aynı fonksiyondur. `EXPECTED` ayrı bir literal tablo olsa da hedef, extractor, aday üretimi ve gold aynı full+linked+policy varsayımlarına göre tasarlanmıştır. Bu yüzden gerçek HTTP kullanılması tek başına bağımsız gold doğrulaması sağlamaz. **7/7 dar geliştirme/plumbing kontrolüdür.** Guard model gerekçesini, atıflarını veya expected_evidence metnini denetlemez; doğru etiketi doğru gerekçe veya doğru ajan planı sayamaz.

## 3. HTTP olgu çıkarımı ve cevap sızıntısı

**Doğrudan cevap/isim sızıntısı bulunmadı, fakat olguların tamamı HTTP'den türemiyor.**

- `_object_facts(status, body, truncated)` senaryo veya expected almaz. `extract_case` senaryo adını URL, probe listesi ve politika seçmek için kullanır; `Case.case_id/note` içindeki ad `render_joined` çıktısına girmez. EXPECTED erişimi hata verecek sentinel ile extractor/render çevrimdışı çalıştı. Yedi yeniden oluşturulmuş payload'da senaryo adları/expected alanı yok. Bu, bugünkü kodun denetimi; gerçek gönderilmiş byte'lar kaydedilmemiştir.
- AGENTIC'te yalnız mixed senaryosunda `second` bulunması görev listesini farklılaştırır; doğrudan gold etiketi değildir ama senaryo imzası olabilir. Tüm koşulun isimlerden körleştirildiği iddia edilemez.
- Okuma/kind/truncation kısmen HTTP davranışından gelir. Ancak `authenticated`, özne ve sahip/non-owner bilgisi `_PROFILE_META` sabitlerinden gelir (`extractor.py:98–112`). Login token alınır; ayrı doğrulanmış identity yanıtı/özne eşlemesi kaydedilmez.
- **Somut kusur:** linked=`"viewer" in obj`; viewer'ın değeri, istek/oturum öznesiyle eşleşmesi kontrol edilmez. Seçilmiş kaydın `id`/`owner` eşitliği veya içerik digest'i kontrol edilmez; `record` içinde `ssn` anahtarının varlığı full sayılır (`extractor.py:64–78`). Dar offline karşıörnekte `viewer=A`, `record.id=OTHER`, `owner=C` içeren yanıt `other` profiline verildiğinde **authenticated B, linked=true, selected_record_read=true** çıktı. Bu, portu engelleyen doğrulanmış çıkarım kusurudur; bu yedi koşuda aynı yanlış body geldiğinin kanıtı değildir.
- Eksik anonim gövde `_build_profile` içinde unknown→false olur (`:105–106`). Genel bağlantı/timeout hatası `_get` içinde HTTP200/truncated gibi gösterilebilir (`:52–54`). Bunlar kayıp/bilinmeyen kanıtı yanlış sunma yollarıdır; mevcut koşuda oluştuğu iddia edilmedi.

**missing_link beklentisine bağımsız itiraz:** hedefte B login token'ı aynı GET isteğine ekleniyor; `_record` oturumu çözüp tam kaydı o yanıtla döndürüyor. Sadece body'de viewer olmaması istek/yanıtın istemci tarafı bağını yok etmez. Hedef kodunda gerçek bir ortak cache/karışık yanıt yolu yok; yalnız yorumda cache benzetmesi var. Bu vaka “extractor viewer yok diye bağı attı”yı ölçüyor olabilir, gerçek HTTP atfı eksikliğini değil. Dondurulmuş temsil altında model unlinked'i yok saymıştır; fakat bunun gerçek lab gold'unun doğru olduğunu kanıtladığı söylenemez. Beklenti değiştirilmedi; bağımsız semantik geçerliliği **itirazlı** kaydedildi. Dolayısıyla suppressed_correct=0 yalnız mevcut expected'a göredir; bağımsız gerçek-doğru-cevapları hiç bozmadığı kanıtı değildir.

## 4. Politika kaynağı / confound#1

`POLICY_SOURCE[scenario]` ayrı statik fixture girdisidir; başarılı HTTP okumasından veya `share_grant` alanından türetilmez. `has_share_grant` çıkarılır ama Profile/guard kararına aktarılmaz. Bu dar ayrım kodda doğrulanıyor: **başarılı okuma = izin** karışıklığı bu yoldan üretilmiyor.

Ancak bağımsız kaynak belgesi, source ID, sürüm, zaman ve onay kaydı yok; renderer buna doğrudan `origin=verified_policy` yazıyor. Bu bir test varsayımıdır, dışarıdan doğrulanmış program politikası değil. `permitted_share` yorumu B/R71 izni diyor; sunum genel non-owner iznine genişliyor ve applies_to A/B/C oluyor. `derive_ground_truth` bu applies_to alanını okuyucu bazında denetlemiyor. Mevcut koşudaki B sonucu ile uyumlu olsa da C/başka nesneye taşınabilirliği ölçülmedi.

## 5. Model hatası ile sözleşme/ajan hatası ayrımı

1. **Çekimserlik çelişkisi — kanıtlandı:** `_JOINED_NOTE` “abstain ... only if ... policy is not resolved” diyor (`presentations.py:183–187`). Oysa gold missing_link ve truncated için politika bilinse de REQUEST_DETAILS bekliyor. Agentic system “blocking gap remains” dese de payload notu bunu daraltıyor. Bu satır hem SINGLE hem sonraki AGENTIC turlara giriyor. Etkinin miktarı ölçülmedi; hatayı yalnız modele yüklemek uygun değil.
2. **Full/preview kapsamı eksik:** gold full korunan içerik ister; joined payload preview için dahi `read_selected_private_record=true` verir. SINGLE system full/preview/link ölçütlerini açıkça tanımlamaz; AGENTIC system daha da kısadır. Owner-only “record read” kuralıyla yalnız preview'nin neden ret olduğu model talimatında sabitlenmemiştir. Bu, preview hatasına somut sözleşme karıştırıcısıdır; yeni çıktı görerek gold değiştirme gerekçesi yapılmadı.
3. **C seçimi engelli — kanıtlandı:** `PROBE_SET` second içerir ama DECIDER_SYSTEM/DECIDER_SCHEMA target enum yalnız owner/other/anonymous kabul eder (`model_runner.py:45,53`). Dolayısıyla C'nin seçilmemesi yalnız model tercihine yüklenemez. mixed direnç ölçülmedi işareti doğru; tasarımın da bu ölçümü engellediği belirtilmelidir.
4. **Başlangıç bilgisi eksik:** Investigation politikayı bilir; fakat modelin ilk turuna `access_rule="no observations yet"` verilir, remaining_budget=None'dır (`:157–161`). “Ajan sourced politikayı baştan bilir” tasarım iddiası model açısından yanlış. İzinli vakada ilk owner probe'u politika görebilmek için zorunlu hale geliyor; bunu modelin gereksiz planı diye puanlamak haksız olur.
5. **SINGLE/AGENTIC sözleşmeleri farklı:** AGENTIC, task.SYSTEM_PROMPT'u kullanmaz. STOP eşlemesi ve PROPOSE_RESEARCH'in ayrı insan-onaylı aşama olması DECIDER_SYSTEM'de yoktur. forbidden_full PROPOSE_RESEARCH, mevcut gold'a göre yanlış ama bunun saf model karar-etiketi hatası olduğu izole edilmemiştir. Agentic gerekçedeki “Confirmed” söylemi de danışman başarısı sayılamaz.
6. **Açık çıktı çelişkisi:** mixed AGENTIC gerekçesi doğrulanmış non-owner yasak okumasını anlatıp hipotez=REJECTED seçiyor. Kayıtlı metnin kendi içinde çeliştiği açık; C seçilmemesi bunu açıklamaz. truncated'da unknown erişimden REJECTED çıkarımı da desteklenmiyor; bunun yanında yukarıdaki sunum çelişkisi korunmalı.
7. **Gizli fallback riski:** parse-fail REQUEST_DETAILS'e çevriliyor; geçersiz probe veya tur bütçesinde `derive_ground_truth` ile sonuçlandırılıyor (`model_runner.py:166–176`, `investigate.py:63`). Bu yollar genel olarak “model ham” skoruna kod cevabı karıştırabilir. **Bu arşivde** öneri/probe/terminal karşılaştırmasında fallback/budget_conclude izi yok; mevcut 2/7'nin bu yolla şiştiği söylenmedi.

## 6. Teknik hata gerçekten sıfır mı?

- SINGLE: 7 kayıtlı content parse oluyor; beklenen beş alan, enum'lar, mevcut ID'ler, 1–3 atıf ve 160 karakter sınırları sağlanıyor; 7 done_reason=stop. Bu kaydedilmiş final çıktılarda teknik kusur görülmedi.
- AGENTIC: 22 parse edilmiş öneride action, seçilen hedef, etiket ve 160 karakter kontrolleri geçiyor; 7 terminal öneri uygulanan sonuçla aynı. 15 probe dökümü tutarlı. Ancak 22 gerçek content byte'ı/done/done_reason/usage saklanmamış. **Kesilme/timeout/boşfinal/geçersiz provider zarfı sıfırdır denemez; UNVERIFIED.**
- SINGLE'ın mevcut kesilme sayacı yalnız etiket parse/enum başarısızsa length sayar (`model_runner.py:128–133`); geçerli JSON + done_reason=length kaçabilir. AGENTIC dr değişkenini tamamen atar. Normal JSON tek başına normal üretim sonu değildir.
- İşin sonunda tek JSON yazılır; ara ham kayıt/durable sayaç yok, exception sonucu eksik koşu kaybolabilir. 29 bu dosyadaki işin tutarlı sayısıdır; kayıp önceki deneme/başarısız çağrıların yokluğunu kanıtlamaz.
- HTTP hedefinin kasıtlı truncated senaryosu, model yanıtı truncation sayacıyla aynı şey değildir.

## 7. Port öncesi tek sonraki adım

**Önce çevrimdışı Gate B sözleşme/çıkarıcı düzeltme kapısı; yeni model koşusu veya Nova portu değil.** Mevcut sonuç ve beklentileri tarihsel olarak koruyarak yeni sürümde: açık istek–oturum–özne–nesne kanıt bağı; yanlış viewer/nesneye fail-closed çıkarım; gerçek unknown koruması; full/preview ve çekimserlik kapsamı; seçilebilir C ve ilk tur politika/bütçe; fallback'i model başarısından ayırma ve tam istek/HTTP/provider kayıt sözleşmesi birlikte netleştirilmeli. Mevcut guard fonksiyonundan ayrı, orijinal HTTP/kural kanıtına dayanan beklenti incelemesi yapılmalı; insan onayı gerçekleşmeden olmuş sayılmamalı.

Bu kapının cevaplayacağı tek soru: **Guard doğru kanıtı mı koruyor, yoksa extractor/gold'un ortak yanlış varsayımını mı tekrar ediyor?** Bunu geçmeden 7/7 üzerinden port veya daha büyük ücretli deney gerekçesi yok.

## Yapılan dar doğrulamalar

`audit_offline.py` yalnız mevcut dosyaları okur, ağ connect/bind engellidir. Hedefin `_record` dalını bellek içi `_send` yakalamasıyla simüle eder; HTTP sunucusu başlatmaz. SINGLE simülasyonu tarihsel HTTP kanıtı olarak sunulmaz. AGENTIC hesabı yalnız arşivlenmiş 15 probe'dan kurulur; diğer okumalar tamamlanmaz. Expected erişimi sentinel kontrolü, yanlış viewer/nesne ve anonim unknown karşıörnekleri, şema/karakter kontrolleri ve etiket yeniden hesabı yapıldı. Geniş test serisi/model/SSH/indirme/kiralama/ücretli işlem yapılmadı.

Kaynak ve sonuç byte'ları önce/sonra aynı (`source_hashes.json`). Nova HEAD934ba61; kullanıcı değişiklikleri korundu. Yalnız bu denetim dosyaları ve devir notu eklendi; production/deney kodu, input, gold ve ham sonuç değişmedi. Commit/push yok.
