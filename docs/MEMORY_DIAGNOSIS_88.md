# 3B yükleme sırasında bellek duruşu — 16 Ekim 2026 Europe/Istanbul

Başlangıç933f62d. Yeni model çağrısı/yükleme, Browser kabulü, build veya tam
regresyon yok. Yalnız kaynak, tarihsel kayıt, envanter ve OS salt okunur ölçümü.

## Hüküm

**Kanıt yetersiz: modelin sürdürülemezliği de geçişin zararsızlığı da ispatlanmadı.**
Duruşun doğrudan nedeni `kern.memorystatus_vm_pressure_level` değerinin ilk
örnekte1'den2'ye çıkmasıdır. Bu OS uyarısıdır, OOM veya model çökmesi değildir.
Koruma amaçlandığı gibi çalışmış; yanlış enum/aritmetik veya düşük fiziksel
free sayfasını doğrudan eşik sanma kusuru bulunmadı. Eşik değiştirilmedi.

| Geçmiş koşu | Süre / tamamlanan yanıt | OS yüzde göstergesi | Swap kullanılan MiB | Gerçek tetik |
|---|---|---|---|---|
|86 ikinci|5.34s /0|47→29|3455.75→3439.75|pressure=2|
|86 üçüncü|98.42s /4|65→33|3147.44 sabit|pressure=2|
|87|10.98s /0|54→34|3107.44 sabit|pressure=2|

İlk iki koşuda dış iOS işi karıştırıcıydı.87'de örneklenen süreç kontrollerinde
bu iş yoktu; bu, bütün kullanıcı uygulamalarının kapandığı anlamına gelmez.
Önceki4 tamamlanan yanıt, 3B'nin bu makinede hiçbir koşulda çalışamayacağı
iddiasını çürütür; sürekli yük/iyi kullanıcı deneyimi kanıtı değildir.

## OS değerlerinin anlamı ve ölçüm sınırı

- Fiziksel RAM16GiB; macOS26.5.2/Darwin25.5.0; vm_stat sayfa16384bayt.
- Kullanıcı alanı sysctl1=NORMAL,2=WARN,4=CRITICAL. Apple kaynak kodu iç enum'u
  dispatch seviyesine çevirir; iç dokümandaki0/1/2/3 ile karıştırılmaz.
  WARN iç warning/urgent seviyelerini birleştirir, yüzde veya süreç kotası değil.
- Apple belgesi pressure'ı free, swap hızı, wired ve cache durumuyla ilişkilendirir.
  Kernel belgesi active/inactive/free/speculative sayfaları geri kazanılabilir
  havuzda değerlendirir; bu havuz yeni iş için masrafsız ayrılabilir RAM değildir.
  Geri kazanma sıkıştırma/swap ve gecikme gerektirebilir.
- `memory_pressure -Q` çıktısının `free_percent` adı fiziksel boş RAM anlamına
  gelmiyor.13:12:25'te6965free sayfa=108.83MiB(~%0.66), araç göstergesi%53.
  Sonraki iki örnekte free0.078→0.096GiB, araç%54, pressure NORMAL. Dolayısıyla
  `%54*16GiB boş` veya `%46 gerçek tüketim` hesabı yapılamaz. Bu OS sürümünün
  CLI yüzde formülü kaynakla birebir eşleştirilmedi; kullanılabilir bayt hesabı
  uydurulmadı. Araç göstergesi ile ham vm_stat ayrı tutuldu.
- Compressor'da **yer kaplayan** sayfalar fiziksel4.343→4.298GiB.
  **Saklanan** sayfaların mantıksal karşılığı19.181→19.157GiB; bu19GiB ek
  resident RAM değildir. Wired2.647→2.656GiB. Kategoriler/örtüşmeler kör
  toplanarak tüketim üretilmedi.
- 13:13:49–13:14:04+03,15.03s yüksüz pencere: swap3099.44MiB sabit;
  swapins+16sayfa(256KiB), swapouts0; compressions0,decompressions1552.
  Kümülatif vm_stat boot sayaçları anlık hız sayılmadı. Sabit kullanılan swap
  tek başına swap I/O olmadığını göstermez; iki yönlü churn da mümkün.
- Apple Silicon CPU/GPU birleşik belleği, paylaşılan sayfalar ve sıkıştırılmış
  bellek nedeniyle RSS toplamı gerçek fiziksel tüketim değildir. Geçmiş
  ~2.05GiB Ollama RSS ne toplam model ayak izi ne GPU kullanımının eksiksiz
  ölçümüdür. `top MEM` ve RSS farklı ölçütler; birbirine eklenmedi.
- Geçmiş örneklerde ayrı zaman damgası/compressor/footprint/swap-I/O hızı yok;
  uyarının süresi, KV/buffer yükleme fazı ve kullanıcı arayüz gecikmesi bilinmiyor.
 2s ölçüm aralığına komut süresi ekleniyor; snapshot atomik değil.

Kaynaklar (16 Ekim erişimi; yayınlanan main kaynak OS binary eşleşmesi değildir):
- https://support.apple.com/en-lamr/guide/activity-monitor/actmntr1004/mac
- https://github.com/apple-oss-distributions/xnu/blob/main/doc/vm/memorystatus_notify.md
- https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_memorystatus_notify.c
  (`convert_internal_pressure_level_to_dispatch_level`, sysctl handler).
- Yerel `man memory_pressure`: available yüzdesi ve baskı üretme seçenekleri.
  Yalnız -Q kullanıldı; -l/-p/-S ile baskı üretilmedi.

## Diğer yük ve Ollama

13:12 RSS sıralamasında Codex renderer~1024MiB, Opera renderer~616MiB,
iOS simulator Nova~460MiB, ChatGPT~371MiB, SpringBoard~306MiB vardı.
13:13 `top MEM` ise WindowServer1599M, Codex1125M, Claude helper1086M,
Opera helper980M, Opera776M ve node606M gösterdi. Farklı zaman/ölçütlerdir;
tek bir sürecin suçlu olduğu çıkarılmadı. Simulator ve kullanıcı uygulamaları
hâlâ yaşıyor; testin bitmesi onların belleğini otomatik boşaltmamış.

Ollama daemon PID94805 tek başına; /api/ps boş, runner/model yok. Aktif
xcodebuild/NovaUITests veya vmware-vmx gözlenmedi; Kali'ye komut gönderilmedi.
Daemon stdout/stderr/dev/ttys000; erişilen kalıcı server logu bulunamadı.
Bu yüzden geçmiş runner buffer/KV/offload gerçek değerleri doğrulanamadı.

Envanter: qwen2.5:3b,3.1B,GGUF,Q4_K_M,1929912432bayt (~1.80GiB dosya).
Dosya boyutu resident ihtiyacı değildir. Envanter context_length32768 model
kapasitesi; deney request num_ctx4096 bunu çalışma isteğinde sınırlar.
Request: output768,temp0,keep_alive0; her çağrı sonunda unload nedeniyle
her çağrı yeniden yükleme maliyeti taşır. Bu tur değiştirilmedi.
Daemon ortamında allowlist ile bakılan NUM_PARALLEL,MAX_LOADED_MODELS,
CONTEXT_LENGTH,KV_CACHE_TYPE,FLASH_ATTENTION,GPU_OVERHEAD,KEEP_ALIVE açık
OLLAMA_* override görülmedi. Varsayılanların etkin değeri bundan tahmin
edilmez. Genel ortam/credential yazdırılmadı.

## Durdurma politikasının değerlendirilmesi

`pressure!=1 OR reported_percent<20 OR swap_growth>256MiB` ilk gözlemde iptal
eder. Unknown pressure da fail-closed. WARN OOM değildir; Apple cached belleği
azaltma sinyali olarak tarif eder. Nova'nın hemen own modeli unload etmesi,
makinenin kullanılabilirliğini korumak için **bilerek daha tutucu bir ürün
politikasıdır**, kapasite benchmark ölçütü değil. Anlık bir geçişi kesebilir;
bu veriden geçişin kabul edilebilir olduğu sonucuna varılamaz.

%20 ve256MiB Nova deney bütçeleridir; Apple'ın evrensel güvenli sınırları değil.
Geçmiş koşuları bu ikisi durdurmadı. Swap büyümesi hızı ölçmez, RSS yalnız
diagnostiktir. Modeli geçirmek için WARN'ı yok sayma/grace ekleme yapılmadı.
İlk uyarıyı izleyip işi sürdürmek farklı risk politikası gerektirir; burada
böyle bir izin varsayılmadı. Unknown/critical veya hissedilir UI sorunu
her durumda derhal own işi durdurmalı; yabancı süreçlere dokunulmamalı.

## Güvenli sonraki koşullar ve gerekirse tek ölçüm planı

Şu an yeni yük deneyi şart değil. Önce kullanıcı isterse gereksiz simulator,
tarayıcı ve diğer ağır oturumlarını kendisi kapatmalı; veriler korunmalı.
Tek bir free yüzde yerine en az60s NORMAL, boş Ollama, build/test olmaması,
sabit compressor/swap-out ve kullanılabilir UI birlikte kaydedilmeli. Bunlar
başlama koşulu olabilir, belirli GB boşluk garantisi veya başarı vaadi değil.

Geçişin nedenini daha iyi ayırmak için sonradan ayrıca izin verilirse:
1 yükleme/1çağrı, en fazla90s; aynı3B/context/output, sıfır retry; yük öncesi
60s yüksüz baseline, yükte1s zaman damgalı pressure/vm_stat/swap-I/O, own
runner kimliği/ayak izi ve redakte KV/buffer ölçümü; ilk mevcut eşikte
iptal/unload, sonrasında30s toparlanma kaydı. Özel model girdisi gerekmez.
Bu plan yük fazını ayırabilir ama uyarı sonrası sürdürmediğinden sürdürülebilir
performansı ispatlayamaz. Böyle bir devam deneyi ancak ayrı risk kararıyla
konuşulabilir; bu tur otomatik uygulanmadı, eşiği gevşetme önerilmedi.

Ölçüm: MEMORY_SNAPSHOT_88.json. Üretim/koruma kodunda somut yanlış hesap
kanıtlanmadığından patch/test koşusu yok; belge ve JSON doğrulandı.
Kullanıcı süreçleri/verileri/emergency/Burp, edit_assets/output korundu.
GitGuardian açık/doğrulanmamış.
