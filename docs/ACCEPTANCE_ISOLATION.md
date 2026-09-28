# Paketli kabulün izolasyonu

`tools/prepare_acceptance.py` built Nova.app'den ayrı `NovaAcceptance.app` üretir. Yalnız sahibi olduğumuz geçici `nova-acceptance-*` kökü, sentinel, sabit `nova.db` ve `control` kullanılır. Bundle içindeki kalıcı marker, GUI aracı uygulamayı environment olmadan yeniden açsa da aynı profili seçer. Marker/sentinel yoksa, kök geçerli değilse veya DB/control symlink ise backend başlamaz; kullanıcı profiline geri düşmez. Ayrı bundle ID kullanılır. Kopya yerel ad hoc codesign gerektirir; production bundle kabul için açılmaz.

Önceki ek örneğin neden v16/üç boş sohbet oluşturduğu: kapatılan production bundle'a GUI aracıyla tekrar bağlanmak uygulamayı environment olmadan başlatabiliyordu; backend varsayılan kullanıcı yolunu seçti. Migration additive/transactional ve backup korumalıydı; GUI kabulünü o profilde sürdürmek uygun değildi. Ayrıca eşzamanlı history initialize çağrıları artık tek Promise üzerinden birleşir.

Bu turda migration sürümü artırılmadı. İzole v15 DB'nin üç defa v16 açılışında orijinal session/history ve ilk backup byte'ları korundu. Geri dönüş `SQLITE_V16.md`'deki offline backup yolu; kullanıcı verisini silme/reset yok.

Gerçek paketli kapat/aç: 2 proje, 5 konuşma, 27 mesaj, 3 görevin authoritative satırları aynı. Eski öneri yürütülemez; token/execution ID arşivden dönmez. Kabul session'ları ile kullanıcı DB session'larının kesişimi sıfır. Kullanıcı backup/control hash'leri değişmedi; eski backup'taki 23 tablo satırlarının tamamı mevcut DB'de korunuyor. Kullanıcı DB'de daha önce oluşmuş ilave görev kayıtları var. Immutable ana dosya okuması WAL'i atlayabildiğinden tüm kullanıcı DB'nin byte/satır eşitliği iddia edilmez.

Kabul artifact'ları geçici profilde kalır; DB, control, ekran görüntüleri, loglar, bundle ve credential Git'e alınmaz. Yeniden kabul için önce bu tool ile yeni izole kopya hazırla; production Nova'yı otomasyon hedefi seçme.
