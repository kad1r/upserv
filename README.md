# UpServ

Windows Server'larda aktif olarak istismar edilen Windows, IIS/HTTP.sys, .NET, PHP ve WordPress core açıklarının kapatılıp kapatılmadığını kontrol eder; açık kalanlar için hangi KB'nin kurulacağını ve ek adımları yazar.

Salt okunurdur: güncelleme kurmaz, ayar değiştirmez. Modül veya kurulum gerektirmez, Windows PowerShell 5.1 ve PowerShell 7 ile çalışır.

## Kullanım

1. İnternete çıkabilen bir makinede kataloğu yenileyin (birkaç dakika sürer, yaklaşık 150 MB indirir):

   ```powershell
   .\Update-Catalog.ps1
   ```

2. `UpServ.ps1`, `catalog.json` ve `guidance.json` dosyalarını aynı klasörde sunucuya kopyalayın ve yönetici olarak çalıştırın. Sunucunun internete çıkması gerekmez.

   ```powershell
   powershell.exe -ExecutionPolicy Bypass -File .\UpServ.ps1
   ```

Birden fazla sunucuyu WinRM üzerinden paralel taramak için (dosyaları sunuculara kopyalamak gerekmez):

```powershell
.\UpServ.ps1 -ComputerName srv1, srv2 -JsonPath rapor.json
.\UpServ.ps1 -ComputerName (Get-Content servers.txt) -Credential (Get-Credential)
```

| Parametre | Açıklama |
| --- | --- |
| `-CheckWindowsUpdate` | Kurulmamış güncellemeler için online Windows Update/WSUS taraması yapar. Yavaştır (bir dakikadan uzun sürebilir). |
| `-SkipUpdates` | Kurulmamış güncelleme listesini atlar. En hızlı seçenek (yaklaşık 1 saniye). |
| `-WebRoot` | IIS veya Apache üzerinden bulunamayan WordPress siteleri için ek klasörler (ör. nginx). |
| `-JsonPath` | Sonuçları JSON dosyasına yazar. |
| `-PassThru` | Ekran raporu yerine nesne döndürür: `.\UpServ.ps1 -PassThru \| Where-Object Status -eq Vulnerable` |

Exit code: `0` açık bulgu yok, `1` açık, yamasız veya restart bekleyen bulgu var, `2` doğrulanamayan kontrol var.

## Durumlar

| Durum | Anlamı |
| --- | --- |
| AÇIK | Düzeltme yayınlanmış ama kurulu değil. |
| YAMA YOK | Ürün destek dışı, düzeltme yayınlanmıyor. |
| RESTART GEREK | Düzeltme kurulu ama restart olmadan etkin değil. |
| DOĞRULANAMADI | Güvenilir karar verilemedi. Kapalı anlamına gelmez. |
| SALDIRI İZİ | Bilinen solucanın zamanlanmış görev adı bulundu. |
| KAPALI | Kurulu build, düzeltilen build'e eşit veya daha yeni. |

## Son kurulumdan bugüne yayınlananlar

Windows ve .NET Framework için, sunucuda kurulu son güncellemeden katalog tarihine kadar yayınlanan her güvenlik güncellemesi sırayla listelenir. Her satırda yayın tarihi, KB, kapattığı CVE sayısı, kaçının kritik olduğu, istismar edilen CVE'ler ve kurulu olup olmadığı yazar.

Liste MSRC verisinden gelir; WSUS onayından ve Windows Update taramasından bağımsızdır. Sunucu en yeni paketi WSUS'tan alamıyorsa rapor bunu belirtir. Güvenlik içermeyen (preview) güncellemeler MSRC'de yer almadığı için listede yoktur. Yayın tarihi, KB'nin kapattığı CVE'lerin çoğunun yayınlandığı gündür; ara (out-of-band) güncellemelerde birkaç gün sapabilir.

Katalog son 12 ayı kapsar. Sunucu daha eskiyse rapor bunu yazar; `.\Update-Catalog.ps1 -Months 24` ile kapsam genişletilebilir.

## Windows Update/WSUS'ta bekleyen güncellemeler

Raporun sonunda Windows Update/WSUS'un sunduğu ama kurulmamış güncellemeler (SQL Server, sürücü vb. dahil) öncelik sırasıyla listelenir:

1. **İSTİSMAR EDİLİYOR:** Bu sunucuda açık olan ve saldırılarda kullanılan bir CVE'yi kapatır.
2. **KRİTİK, ÖNEMLİ, ORTA, DÜŞÜK:** Microsoft'un önem derecesi. Güncellemede derece yoksa MSRC kataloğundan tamamlanır.
3. **GÜVENLİK (derecesiz):** Güvenlik güncellemesi, ama derece bilgisi bulunamadı. ÖNEMLİ ile ORTA arasında gösterilir.
4. **DİĞER:** Sürücü, tanım ve güvenlik dışı güncellemeler.

Liste varsayılan olarak Windows'un yaptığı son taramanın sonucundan okunur ve taramanın tarihi yazılır; bu adım yaklaşık 7-10 saniye ekler. Son tarama 7 günden eskiyse "güncelleme yok" sonucu DOĞRULANAMADI sayılır. WSUS kullanılıyorsa yalnızca onaylanmış güncellemeler görünür.

## Nasıl karar veriyor

- **Windows / IIS / HTTP.sys:** Çalışan OS build'i, MSRC'nin o CVE için yayınladığı `FixedBuild` ile karşılaştırılır. KB numarası aranmaz; bu yüzden yerine yenisi geçmiş güncellemeler yanlış alarm vermez. Server 2025 hotpatch build'leri ayrı değerlendirilir.
- **NemesIIS:** 32/64-bit Framework klasörleri ve GAC'taki tüm `System.Web.dll` kopyaları kontrol edilir.
- **.NET 8+:** Her kanalın kurulu en yeni runtime'ı, yayınlanmış son güvenlik sürümüyle karşılaştırılır.
- **PHP:** IIS FastCGI ayarındaki, Apache'ye bağlı ve bilinen klasörlerdeki (`C:\PHP*`, `Program Files\PHP`, XAMPP, WAMP, Laragon) kurulumlar php.net'in güvenlik sürümleriyle karşılaştırılır.
- **WordPress core:** IIS ve Apache site klasörleri ile iki alt seviyesi taranır. Karar, wordpress.org'un sürüm listesine göre verilir. Eski ama yamalı dallar BİLGİ olarak görünür.
- **WordPress eklentileri:** Yalnızca ad ve sürümleriyle listelenir, açık kontrolü yapılmaz. Etkin olup olmadıkları veritabanında tutulduğu için belirtilmez.
- **Restart:** CBS paket durumu, bekleyen restart kaydı ve kurulum zamanının son açılışla karşılaştırılması.

## Yeni açıklar

`Update-Catalog.ps1` her çalıştığında son 12 ayın (`-Months` ile değişir) MSRC verisini, CISA KEV listesini ve .NET, PHP, WordPress sürüm bilgilerini okur. İstismar edildiği bildirilen Windows, PHP ve WordPress core açıkları kod değişmeden rapora girer. `guidance.json` yalnızca takma ad, geçici önlem ve yama sonrası adımlar gibi elle yazılan bilgileri içerir. Yeni bir .NET Framework açığı, buraya `"systemWeb": true` ile eklenene kadar DOĞRULANAMADI görünür.

Patch Tuesday'den ve acil (out-of-band) güncellemelerden sonra kataloğu yenileyin. Tarayıcı 7 günden eski katalogda uyarır.

## Sınırlar

- Exchange, SharePoint, SQL Server, Apache, nginx ve MySQL/MariaDB açıkları kontrol edilmez; kuruluysa raporda belirtilir.
- WordPress eklenti ve tema açıkları kontrol edilmez; bunun için Wordfence veya WPScan kullanın.
- Ağ paylaşımındaki (UNC) siteler taranmaz, raporda belirtilir.
- Self-contained yayınlanmış .NET uygulamaları ve NuGet paket açıkları görülmez.
- Saldırı izi kontrolü yalnızca iki görev adına bakar. Temiz çıkması, sunucunun ele geçirilmediğini kanıtlamaz.

## Test

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\tests\UpServ.Tests.ps1
pwsh -File .\tests\UpServ.Tests.ps1
```
