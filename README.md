<img width="960" height="600" alt="image" src="https://github.com/user-attachments/assets/0d284c6e-8606-425c-b782-ebd543fc8781" /> <img width="960" height="600" alt="image" src="https://github.com/user-attachments/assets/4d30e0a5-28ba-43ca-82c7-d4668ba65b28" /> <img width="960" height="600" alt="image" src="https://github.com/user-attachments/assets/899d17a1-64f3-449a-83f1-6bfdf779fafc" />





DESCRIPTION:
"need-to-see" is a convenient, good-looking RTSP player for Linux and windows created in response to the pain of watching streams through basic tools that only try a single decoding format. Logs are built right into this player, making it easy to see where issues occur, which helps identify problems and properly view the stream.

METHODS USED BY THE TOOL:
This tool automatically parses the headers sent by the camera and selects the right tool based on the responses.
The tool sends both full and relative DESCRIBE requests, which bypasses 400 responses.
The tool changes the User-Agent if the device responds with a 403 error.
The tool supports redirects (301 and 302 responses) up to 2 hops deep.
Support for RTSPS (rtsps://) over TLS (default port 322), including cameras with self-signed certificates, RTSPS redirects, and TLS support inside the built-in proxy.
Cross-platform UI and playback (X11 on Linux, HWND + GPU output on Windows, plus Windows VPN adapter detection via ipconfig and layout-independent hotkeys).
Full support for Basic and Digest methods. The script properly generates the hash and Base-64 encoding.
Multi-track support. The script sets up an audio channel if the parser detects audio support on the device.
RTP traffic sniffing. The script reads incoming binary packets if the device replied 200 to the PLAY command and checks them for keyframes across different camera types.
TEARDOWN closing, no hanging connections.
Built-in relay/proxy (!!). If the parser detects non-standard inclusions in the binary data (relative URI, missing CSeq, non-standard User-Agent, and also if mpv/vlc could not open the stream directly), the tool opens a local proxy on 127.0.0.1 to accept the non-standard video stream and automatically edit it (removing extra text insertions, unexpected service data, and returning clean frames of the video channel). Afterwards, the already edited packet goes into the main socket, which decodes the standardized stream.
Support for non-standard timestamps and missing frame size information.
When the connection drops, the script tries to reconnect to the device.
A function toggle that cuts off attempts to establish a UDP connection to avoid wasting time (if you know for sure that a firewall won't let unknown UDP traffic through (especially that intensive)).
Two independent engines: libmpv and libvlc.
Dynamic increases of probesize and analyzeduration when SDP information is missing.
Checking active internet interfaces on an abnormally fast ping (checks for an active VPN tunnel).
Cool tkinter GUI!

REQUIREMENTS:
Python 3.10+
Linux with an X11 display server
python3-tk, libmpv and vlc
python-mpv>=1.0 and python-vlc>=3.0

REQUIREMENTS (Windows):
Python 3.10+ (64-bit, with Tkinter included in the official installer)
Installed 64-bit VLC and/or libmpv-2.dll (mpv-2.dll) placed next to see_all.py or in PATH
python-mpv>=1.0 and python-vlc>=3.0

USAGE:
git clone https://github.com/Bl00dr4yne/need-to-see.git
cd need-to-see
sudo apt install python3-tk libmpv2 vlc
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python see_all.py
paste your RTSP stream into the script and click the arrow button, then thoroughly enjoy the interface, the logs, and after that your stream!

USAGE (Windows):
git clone https://github.com/Bl00dr4yne/need-to-see.git
cd need-to-see
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python see_all.py
paste your RTSP stream into the script and click the arrow button, then thoroughly enjoy the interface, the logs, and after that your stream!

DISCLAIMER:
This tool is intended strictly for viewing ONLY YOUR OWN streams that you have legal access to. need-to-see solves issues with protocols unknown to you and was not created for bruteforcing, bypassing security, or scanning other people's cameras.


РУССКАЯ ВЕРСИЯ:

ОПИСАНИЕ:
"need-to-see" это удобный, красивый rtsp плеер на linux и windows соданный в ответ на боль просмотра потоков через базовые инструменты которые пробуют один формат декодировки. В данный плеер вшиты логи, по которым легко понять где возникают трудности, что помогает в идентификации проблем и корректном просмотре трансляции.

МЕТОДЫ КОТОРЫЕ ИСПОЛЬЗУЕТ ИНСТРУМЕНТ:
Данный инструмент автоматически парсит заголовки, которые отправляет камера, и на основе ответов выбирает правильный инструмент.
Инструмент шлет полный и относительный DESCRIBE, что обходит ответ 400.
Инструмент меняет User-Agent, если устройство отвечает 403-ей ошибкой.
Инструмент поддерживает редиректы (301 и 302 ответы) глубиной в 2 прыжка.
Полная поддержка Basic и Digest методов. Скрипт исправно формирует хэш и Base-64 кодировку.
Поддержка нескольких дорожек. Скрипт формирует аудиоканал, если парсер определил поддержку аудио на устройстве.
Поддержка RTSPS (rtsps://) поверх TLS (порт по умолчанию 322), включая работу с самоподписанными сертификатами камер, RTSPS-редиректы и проброс TLS через встроенный прокси.
Кроссплатформенный вывод видео и интерфейс (X11 на Linux, HWND + GPU на Windows, а также определение активных VPN-адаптеров через ipconfig и работающие горячие клавиши в обеих раскладках).
Снифинг RTP трафика. Скрипт читает приходящие бинарные пакеты, если устройство ответило 200 на команду PLAY и проверяет в них наличие ключевых кадров для разных типов камер.
TEARDOWN-закрытие, никаких висящих соединений.
Встроенный ретранслятор/прокси (!!). Если парсер обнаружил нестандартные включения в бинарных данных (относительный URI, отсутствие CSeq, нестандартный User-Agent, а также, если mpv/vlc напрямую не смогли открыть поток), инструмент открывает локальный прокси на 127.0.0.1 для принятия нестандартного видеопотока и его автоматического редактирования (удаление лишних текстовых вставок, неожиданной служебной информации и возвращает чистые кадры видеоканала). После уже отредактированный пакет летит в основной сокет, который декодирует стандартизированный поток.
Поддержка нестандартных таймкодов и отсутствующей информации о размере кадра.
При обрыве соединения скрипт пробует переподключиться к устройству.
Функциональная клавиша, которая обрубает попытки установить udp соединение, во избежание траты времени (если вы точно знаете, что фаервол не пропустит неизвестный udp-трафик (особенно столь интенсивный)).
Два независимых движка: libmpv и libvlc.
Динамические увеличения probesize и analyzeduration при отсутствии sdp информации.
Проверка активных интернет интерфейсов при аномально быстром ping (проверяет наличие активного vpn туннеля).
Крутой GUI на tkinter!

ТРЕБОВАНИЯ:
Python 3.10+
Linux с X11 дисплей сервером
python3-tk, libmpv и vlc
python-mpv>=1.0 и python-vlc>=3.0

ТРЕБОВАНИЯ (Windows):
Python 3.10+ (64-bit, Tkinter входит в стандартный установщик Python)
Установленный 64-битный VLC и/или библиотека libmpv-2.dll (mpv-2.dll) рядом с see_all.py или в PATH
python-mpv>=1.0 и python-vlc>=3.0

ИСПОЛЬЗОВАНИЕ:
git clone https://github.com/Bl00dr4yne/need-to-see.git
cd need-to-see
sudo apt install python3-tk libmpv2 vlc
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python see_all.py
в скрипт вставляете ваш rtsp поток и нажимаете стрелочку, далее усердно наслаждаетесь интерфейсом, логами, а после вашей трансляцией!

ИСПОЛЬЗОВАНИЕ (Windows):
git clone https://github.com/Bl00dr4yne/need-to-see.git
cd need-to-see
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python see_all.py
в скрипт вставляете ваш rtsp поток и нажимаете стрелочку, далее усердно наслаждаетесь интерфейсом, логами, а после вашей трансляцией!

ДИСКЛЕЙМЕР:
Данный инструмент предназначен для просмотра только СВОИХ трансляций, доступ к которым у вас есть согласно закону. need-to-see решает проблемы с неизвестными вам протоколами и не создавался для брутфорса, обхода защиты или сканирования чужих камер. 
