# Sunum99 sınırlı karşılaştırma planı — 18 Ekim 2026

Durum: yalnız plan; çağrı/indirme/kiralama yok. HEAD `934ba61`; mevcut
presentation_99 manifest hash'leri doğrulandı. Üretim, dönüşüm, dondurulmuş
girdiler, beklentiler ve geçmiş sonuçlar değiştirilmedi.

**Soru:** Aynı olgularda tip ayrımı, doğru çekimserlik ve politika yorumunu
koruyarak kimlik–nesne karışıklığını bu geliştirme vakalarında azaltıyor mu?

1. **Sabit koşullar:** `gemma4:31b-it-qat`, digest
   `e0812a55773bfeac846b2d605b4d93638b8dfa7119d9587f3d91475afc78185e`,
   Ollama0.35.0; context32768/output2048, think=false, temperature1,
   top_p0.95/top_k64/seed97, stream=false, truncate=false, keep_alive0.
   6vaka×2sunum, en fazla12gönderim;120s/çağrı,1800s toplam koşu bütçesi.
   Retry, otomatik düzeltme veya ayar/model değişimi yok. held-11 skora eklenmez.

2. **Önceden sabit sıra:** F=flat_context, T=typed_context.
   `C01-F, C01-T, C02-T, C02-F, C03-F, C03-T, C04-T, C04-F,
   C05-F, C05-T, C06-T, C06-F`.
   Her sunum üç kez ilk, üç kez ikinci; her çağrı yalnız ortak system.txt,
   seçilen user kolu ve vakaya ait aynı response_schema ile bağımsız bağlamda.
   Önceki cevap, gold, rubrik, provenance veya diğer kol gönderilmez.

3. **Sığma ve kabul:** Gönderimden önce tüm12tam isteği oluşturup hash'le;
   manifest, model digest, sürüm ve ayarları doğrula. Yeni sunum daha uzundur:
   UTF-8 JSON tam istek ölçümü F=7093–8131byte, T=10704–11759byte
   (ensure_ascii=false; wire boşluk/kaçış biçimine bağlıdır). Bu token ölçümü
   değildir. Mevcut muhafazakâr system+user+schema byte sınırı+1024pay+2048çıktı
   hesabı tüm kollarda32768altında, en fazla13789; nihai gönderim biçimiyle tekrar
   denetlenir. Native template/şema ek yükünün bu paya sığdığı doğrulanamıyorsa
   veya girdi sığmıyorsa gönderme; sessiz truncation yok. Aynı60s başlangıç,
   boş resident liste ve mevcut RAM/cgroup/GPU/swap korumaları uygulanır.

4. **Dar anlam hatası istisnası:** Bu12çağrılık sentetik, hedef ağına veya araca
   erişmeyen karşılaştırmada semantik puanlama gönderimleri onaylayan kapı olmaz.
   Eski sunumun yanlış cevabı, olgu/kural hatası dahil, eşleşen yeni sunumu
   otomatik engellemez; iki kolun başarısızlıkları da kaydedilir. Anlam hataları
   bu sınırlı karşılaştırma içinde saklanıp ayrı incelenir. Bu planın yerel
   istisnası önceki geliştirme belgelerindeki semantik erken duruş ifadesini
   yalnız bu karşılaştırma için sınırlar; remote98 runner/checkpoint ve üretim
   duruş kurallarına uygulanmaz. Hiçbir cevap araç yürütme/yeni aşama yetkisi
   vermez; gerçek araç veya hedef trafiği mümkün olmayacak.

5. **Zorunlu duruş:** Kaynak, bütünlük, sürüm/digest/ayar, sığma veya provider
   hatası/zaman aşımında dur. Eksik/kesilmiş yanıtı anlam hatası diye puanlama;
   tamamlanmış fakat şemaya uymayan yanıtı teknik çıktı başarısızlığı olarak
   ayrıca kaydet. Tamamlanan çağrıyı yeniden gönderme; eksik çiftleri başarı
   veya iyileşme sayma. Kiralama kullanılacaksa mevcut90dk yerel sınır Pod'u
   silmez/ücreti durdurmaz; yalnız deney modeli unload edilip sonuçlar alınır,
   kaynak silinir ve silinme ayrıca doğrulanır.

6. **Kayıt ve inceleme:** Her isteği ve her ham cevabı, başarısızlıklar dahil,
   hemen kalıcı yaz/hash'le. Çağrı kimliği, sıra, süre, finish reason, tokenlar,
   kaynak ölçümleri ve hataları sakla. Şema, karar, hipotez, gerekçe tutarlılığı,
   doğru çekimserlik/eksik bilgi, uydurma gözlem ve yanlış bulgu ayrı puanlanır;
   iki kolun bütün çıktıları tutulur. Beklentiler çıktıya göre değiştirilmez.
   Ortak karar+hipotez doğruluğu yalnız tutarlı gerekçeyle yorumlanır; yeni kolun
   kritik hatası gizlenmez. Tam çiftlerde kazanım/kayıp/eşitlik ve eksikler ayrı
   gösterilir; eşitlik iyileşme kanıtı değildir.

Altı vaka AI yapımı geliştirme setidir; insan uzman incelemesi PENDING.
Başarı genel araştırma/bug bounty yeterliliği değildir; küçük örneklem ve
stokastik değişkenlik sürer. Yeni runner veya test serisi hazırlanmadı.
Bu plan çağrı/kiralama başlatma yetkisi vermez; ölçüm için ayrıca onay gerekir.
