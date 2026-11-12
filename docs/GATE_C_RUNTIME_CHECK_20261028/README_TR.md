# Altı istekli runtime kontrolü — 28 Ekim 2026

**Canlı KAPALI; yalnız çevrimdışı hazırlık.** Model çağrısı/kiralama yapılmadı. Nova üretimi ve önceki Gate B/C paketleri korunur.

## Kanıt ve tek soru

Eski arşiv SHA256: `0667bd5e60312a83009b35fe8eecb87dc875c951805acbfde2fff7aa477c4c80`. Beş cevap tamamlandı; altıncı girişimde CUDA illegal memory access → llama-server abort → HTTP500. RUN#2 **INCOMPLETE** kalır; seed23/37 çalışmadı. Pod silinmesi ve0/hr kullanıcı beyanıdır, bağımsız faturalama doğrulaması değildir.

Soru: **Aynı altı kayıtlı istek, Flash Attention açıkça kapatıldığında runtime hatası olmadan tamamlanıyor mu?** Çökmenin nedeni kesin FA değildir; tek tamamlanma kalıcı kararlılık/nedensellik kanıtı olmaz. Bu, sonuca göre seçilmiş dar teknik teşhistir; önceki başarısız deneyi gizlemez ve genel model yeteneği ölçmez.

Dayanak: [Ollama0.35.0 llama_server.go](https://github.com/ollama/ollama/blob/v0.35.0/llm/llama_server.go), `LlamaServerFlashAttention`/`appendFlashAttentionArgs`: açık false -> `--flash-attn off`; ortam değişkeni tanımsızsa desteklenen GPU'da auto. Eski başlangıç env dökümündeki false tek başına etkin FA-off kanıtı değildir; runner logunda FA enabled vardı. [Aynı sürüm envconfig](https://github.com/ollama/ollama/blob/v0.35.0/envconfig/config.go) boolean ve varsayılan f16 KV davranışını tanımlar. [llama.cpp issue26609](https://github.com/ggml-org/llama.cpp/issues/26609) FA-off ile kaybolan Qwen MoE hatasını **farklı GPU/OS/offload** koşullarında bildirir; bizim hata için doğrulanmış düzeltme değildir. Kaynaklar28Ekim2026 incelendi.

## Önceden sabit tasarım

Tek önerilen runtime değişkeni `OLLAMA_FLASH_ATTENTION=0`; Ollama0.35.0, model/tam digest, prompt/system/şema ve sampling aynı. Sürüm/CUDA library/batch/KV değişmez. PLAN'daki digest önceden dışarıdan dondurulmuştur; yeni Pod'un cevabından türetilmez.

- qwen3.6:35b-a3b-q4_K_M; digest `07d35212591fc27746f0a317c975a6d68754fb38e9053d82e25f06057af28522`.
- think=true, ctx16384, output8192, seed11; temperature0.7, top_p0.95, top_k20, min_p0, repeat_penalty1, presence/frequency0.
- İstek1→6; en fazla6 çağrı;300s/çağrı,900s toplam. Altı çağrının tavanları900s'ye sığmak zorunda değil; süre dolunca eksik bırakılır. Retry/resume yok; girişim göndermeden önce fsync, ayrı çıktı ve tek kullanımlık kilit. Belirsiz gönderimi yeni dizin/kopyayla yinelemek yasaktır.
- Kayıtlı JSON istek nesneleri aynı; wire-byte kaydı olmadığı için eski JSON boşluk/anahtar sırası birebirliği iddia edilmez. Eski assistant yanıtları ve sentetik gözlemler sonraki kayıtlı isteklerin içinde kalır; yeni cevaplar sonraki girdiyi değiştirmez. **Bu sabit geçmiş tekrarıdır, yeni agentic keşif değil.** Cache/checkpoint başlangıcı eski çökme anıyla bit-düzeyinde aynı değildir.
- Boş resident listeden başla; ilave warmup yok. Altı çağrı arasında unload yok; varsayılan keepalive değişmez. Yeni cevaplar ham thinking/content ve metriklerle saklanır; hiçbir action/HTTP hedefi çalıştırılmaz. Gold/rubrik okunmaz, anlam veya şema başarısı puanlanmaz.
- Teknik tamamlanma:6done=true, length değil, boş olmayan parse edilebilir nihai JSON, gözlenen prompt+rezerv sığıyor, etkin FA-off doğrulanıyor. Kesilme/boş içerik/bozuk JSON/timeout/provider veya runtime doğrulama sorunu ayrı teknik duruş; başarı değil. Prompt sayımı sessiz input kesilmesinin yokluğunu kanıtlamaz.

## Şimdi Mac'te — ağsız

Bu klasörde:
```bash
python3 -B probe.py
python3 -B -m unittest -v test_probe
```
`--live` bu kopyada metadata isteğinden bile önce engellenir. MANIFEST tam dosya setini/hash'leri doğrular. Paket yalnız gerekli kod, altı sentetik istek ve kısa kanıttır. bob/carol parolaları ve oturum değerleri sentetik laboratuvar verisidir; özel repo/SSH anahtarı/gerçek credential yok.

## Canlı için kalan inceleme kapısı — henüz yapılmadı

1. Bu kod/tasarım bağımsız incelensin. Ayrı kopyada yalnız PLAN.live_enabled=true ve manifest değişikliği gözden geçirilip dondurulmalı. Mevcut kapalı kopyayı değiştirmeyin. Bu tur canlı kopya veya yeni koşu yetkisi verilmiş sayılmaz.
2. Güncel teklif, A40/48GB, containerRAM50GB, disk60GB, image/driver doğrulanmalı. Önceki manuel kaynak kabulü korunur:60s normal durum, host/cgroup dar kapasitesi/boşluk, swap hareketi, boş resident ve ağır iş yok. **Bu paket otomatik cgroup/GPU kaynak monitorü değildir.** Kaynak uyarısında dur; kullanıcı süreçlerini kapatma.
3. Yeni Ollama server taze logla, yalnız127.0.0.1:11434, NUM_PARALLEL=1, MAX_LOADED_MODELS=1, açık FLASH_ATTENTION=0 ile başlamalı. Başka server varsa kendiliğinden kapatma. `/proc` üzerinden PID+whitelist ortamı+listener socket sahipliği doğrulanır. İlk yanıttan sonra etkin FA-off logda görülmezse ikinci çağrı yok; yalnız envfalse kabul edilmez. Log biçimi farklıysa doğrulanmadı diye durur, operatör onayıyla aşılmaz.
4. API version+tam digest uyuşmazlığında0chat; başlangıç resident boş değilse0chat. /api/ps her yanıtın ardından kaydedilir. Tam GPU yerleşimi ancak log/ölçüm desteklerse söylenir. Kopya bütünlüğü yerel manifestle denetlenir; manifest hash'ini Mac'ten dışarıdan karşılaştırın.

İncelenmiş canlı kopya ve ayrıca koşu onayı SONRASINDA arayüz (yer tutucular):
```text
python3 -B probe.py --live --expect-digest TAM_DONDURULMUS_DIGEST --server-pid OLLAMA_SERVE_PID --server-log TAZE_LOG --pod-created-unix GERCEK_OLUSTURMA_UNIX --out YENI_SONUC_DIZINI
```
`nohup` bağlantı kopmasına yardımcıdır, Pod/disk kaybına garanti değildir.90dk Pod oluşturulmasından, son5dk aktarım rezervi; çağrı kalan süreyle sınırlı. Bu sınır/timeout/transport.close **Pod'u silmez/faturayı durdurmaz**. Timeout sonrası sunucu üretimi sürüyor olabilir; yeni istek/retry yapma. Kaynak uyarısında model durdurma ve Pod sonlandırma operatör sorumluluğudur.

## Sonuç alma ve kapatma

Bitişte yalnız deney modelini `OLLAMA_HOST=127.0.0.1:11434 ollama stop qwen3.6:35b-a3b-q4_K_M` ile durdur; `/api/ps` ile yokluğunu doğrula. Sonuç dizini+taze Ollama logu+kaynak ölçümleri+PLAN/manifest birlikte arşivlenir. Pod SHA256 ve Mac SHA256 eşleşsin; SCP adres/port/anahtar yeni Pod'a göre yerelde doldurulur. Mac'te:
```bash
python3 -B probe.py --verify-results /ABSOLUTE/MAC/RESULT_DIRECTORY
```
Hash doğrulaması başarı puanı değildir. Aktarım sorunu yalnız aktarım tekrarıdır; model yeniden çalıştırılmaz.90dk içinde aktarım çözülemezse sınırı sessiz uzatma; veri kaybı/sonlandırma kararını kullanıcı verir. Panelde doğru Pod→Terminate/Delete, listeden silinme ve spend rate doğrulama. İnceleme GPU kapandıktan sonra.

Eski$.598/saat varsayımıyla15dk test≈$.1495; kurulum/indirme/aktarım eklenir.90dk≈$.897, vergi/kur hariç; güncel teklif/fatura/tamamlanma garantisi yok. Teknik kontrol geçse bile tam RUN#2 otomatik başlamaz. Yeniden çökmede aynı ücretli döngüyü tekrarlamak yerine hata kaydı hazırlanır; dışarı iletim için ayrıca onay gerekir.
