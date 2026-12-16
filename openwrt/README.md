# OpenWrt 25.12+ fw4/nftables. 
- Red WiFi abierta aparte (192.168.2.0/24) con aislamiento de clientes
- Portal con la carpeta `public` del repo
- Al aceptar: solo dominios y rangos permitidos, por MAC, durante 1h
- Limite por cliente (128 kbytes/s = 1 Mbit/s subida y bajada)
- Sin acceso a LuCI, SSH, LAN, red del modem ni entre clientes
- Sobrevive a sysupgrade (se agrega a /etc/sysupgrade.conf)
- Preconfigurado para solo WhatsApp.com si no lo cambias.

## Requisitos

- Reemplazar `dnsmasq` por `dnsmasq-full` (puedes incluir en la imagen https://firmware-selector.openwrt.org/)
- Una radio libre para un SSID extra (por defecto `radio0`)
- Que 192.168.2.0/24 no choque con otra red

## Instalar

Entra a la Terminal SSH del router y Pega:

```
wget -qO /tmp/ps.sh https://raw.githubusercontent.com/weskerty/PortalSecuestrao/main/openwrt/ps.sh && sh /tmp/ps.sh
```

Los servicios se reinician en segundo plano; si la sesion se corta por WiFi, reconectar y revisar `cat /tmp/ps.log` (debe terminar en LISTO).

Si `/www-ps` ya tiene archivos (por ejemplo un `index.html` propio copiado con `scp -O -r public root@192.168.1.1:/www-ps`), se usan esos; lo que falte se descarga del repo.

## Variables

Se pasan antes de `sh`, ejemplo: `PS_SSID="Mi WiFi" PS_KBPS=256 sh /tmp/ps.sh`

| Variable | Defecto |
|---|---|
| PS_SSID | WiFi Gratis😻CheAgana.com |
| PS_RADIO | radio0 |
| PS_NET | 192.168.2 |
| PS_KBPS | 128 (kbytes/s por cliente) |
| PS_TIME | 1h |
| PS_DOM | whatsapp.net whatsapp.com |
| PS_RNG | 3.33.221.48 3.33.252.61 15.197.206.217 15.197.210.208 |
| PS_URL | raw de `public` en este repo |

## Quitar

```
sh /tmp/ps.sh rm
```

## Revisar

```
nft list set inet fw4 ps_m
nft list set inet fw4 ps_a4
```

## Limites

- HTTPS no dispara el portal; el telefono lo detecta por su prueba http
- DNS privado estricto en Android rompe el portal
- Cambiar la MAC lo evita
- Si "Software flow offloading" esta activo, las conexiones se saltan el limite y la hora
- Reiniciar el firewall o el router borra los autorizados (que de todos modos se reinician cada hora)
