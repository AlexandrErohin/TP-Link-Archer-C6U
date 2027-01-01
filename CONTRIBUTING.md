# Adding Support For Your Model

The best way would be great if you create Pull Request with a new class for your router witch extends [AbstractRouter](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/blob/main/tplinkrouterc6u/client_abstract.py#L8)

For example
 - [Class for routers XDR series](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/blob/main/tplinkrouterc6u/client/xdr.py#L18)
 - [Class for routers C80|C6V4 series](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/blob/main/tplinkrouterc6u/client/c80.py#L87)
 - [Class for routers DECO series](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/blob/main/tplinkrouterc6u/client/deco.py#L15)
 - [Class for Mercusys Halo H50G (code=7 login)](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/blob/main/tplinkrouterc6u/client/halo_h50g.py#L34)
 - [Class for routers AX series](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/blob/main/tplinkrouterc6u/client/c6u.py#L478)
 - [Class for routers MR and VR series](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/blob/main/tplinkrouterc6u/client/mr.py#L590)
 - [Class for routers VR1200 series](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/blob/main/tplinkrouterc6u/client/vr.py#L8)
 - [Class for routers EX series](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/blob/main/tplinkrouterc6u/client/ex.py#L21)
 - [Class for routers WDR series](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/blob/main/tplinkrouterc6u/client/wdr.py#L199)
 - [Class for routers RE series](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/blob/main/tplinkrouterc6u/client/re330.py#L68)
 - [Class for TL-WA850RE (`/data/` JSON API)](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/blob/main/tplinkrouterc6u/client/wa850re.py#L16)
 - [Class for routers BE series](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/blob/main/tplinkrouterc6u/client/sg.py#L39)
 - [Class for routers R series](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/blob/main/tplinkrouterc6u/client/r.py#L17)
 - [Class for Omada gateways in standalone mode (ER605)](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/blob/main/tplinkrouterc6u/client/er.py#L15)
  