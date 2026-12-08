# 4. Calibragem: tirar o ruído sem perder o sinal

Um SIEM que alerta demais é ignorado, e aí o alerta que importa passa despercebido. Esta é a parte que leva mais tempo e a que mais faz diferença.

**Ponto de partida neste projeto:** mais de 900 alertas por minuto no primeiro dia.
**Resultado:** poucos alertas por hora no Telegram, cada um com um "e agora?" definido.

## 4.1 Descubra de onde vem o volume

Antes de mexer em qualquer regra, conte. No servidor, este comando lista as regras que mais disparam no arquivo de alertas:

```bash
sudo tail -n 50000 /var/ossec/logs/alerts/alerts.json | python3 -c "
import sys, json, collections
c = collections.Counter()
for l in sys.stdin:
    try: a = json.loads(l)
    except ValueError: continue
    c[(a['rule']['id'], a['rule']['level'], a['rule']['description'][:70], a['agent']['name'])] += 1
for k, v in c.most_common(20): print(v, k)"
```

Quase sempre, 2 ou 3 regras respondem pela maior parte do volume.

## 4.2 Técnicas usadas

### Rotina em nível 0, sinal dentro da rotina para cima

O bloqueio do filtro de conteúdo do firewall (`m=14`) era cerca de 99% do volume. Desligar tudo seria perder informação. Por isso, o kit tem três camadas:

```
100400  nível 0   todo bloqueio de site                 (ruído)
 └ 100401  nível 9   categoria perigosa (malware, phishing...)  (registrado)
    └ 100402  nível 12  5+ da mesma máquina em 10 min           (alerta)
```

### Exceções estreitas para ruído aceito

Alguns ruídos têm causa conhecida que a TI decide não corrigir agora: um equipamento legado com conta dessincronizada, uma estação com credencial antiga salva, um sistema de monitoramento que faz login no firewall a cada minuto. A exceção deve amarrar **tudo o que identifica aquele caso**, e nada além disso:

```xml
<!-- RISCO ACEITO (data, quem decidiu): <motivo>. Correção na origem: <o que resolveria>. -->
<rule id="100208" level="0">
  <if_sid>60104</if_sid>
  <field name="win.system.eventID">^4776$</field>
  <field name="win.eventdata.targetUserName" type="pcre2">(?i)^usuario-antigo$</field>
  <field name="win.eventdata.workstation" type="pcre2">(?i)^ESTACAO-01$</field>
  <field name="win.eventdata.status" type="pcre2">(?i)^0xc0000064$</field>
  <description>SOC: ESTACAO-01 tentando usuário inexistente (risco aceito)</description>
</rule>
```

Regras práticas:

- **Nunca** silencie a regra-pai inteira. Se um invasor usar outra conta, outra máquina ou outro erro, o alerta continua saindo.
- Uma exceção de nível 0 também **não conta** para as regras de frequência (ex.: 60204 "múltiplas falhas de logon"), porque o grupo `authentication_failed` fica na regra-pai que ela substitui.
- Documente no comentário **quem decidiu, quando e qual seria a correção**. Exceção sem dono vira permanente.
- Use o tipo `pcre2` e ancore (`^...$`). Um `match` solto pega mais do que você imagina.

### Substituir o decoder em vez de remendar

O decoder nativo do SonicWall encadeia os campos (`offset="after_regex"`). Quando um campo esperado falta, como `src=IP:porta` nos logins de admin, todos os campos seguintes se perdem. O decoder do kit extrai cada campo de forma independente e mantém o nome do decoder-pai, para que as regras nativas (4800-4851) continuem valendo. O nativo é desligado com `decoder_exclude`.

### Volume de Windows

Num controlador de domínio, logoffs (4634) e acessos a `IPC$`, `SYSVOL` e `NETLOGON` (5140) somam milhares de eventos por hora, sem valor de detecção. Eles ficam em nível 0 (regras 100206 e 100207). Os logons (4624) continuam registrados.

### Coleta seletiva nos hipervisores

Em vez de ler tudo, o agente do Proxmox lê o journald filtrado por `SYSLOG_IDENTIFIER`. A integridade de arquivos ignora discos de VM e o estado do cluster. Assim cai o volume de eventos e também o consumo de CPU e disco nos nós.

### Não alertar sobre o próprio SOC

Comandos de administração do servidor do SOC podem disparar as regras de "sudo suspeito". Durante a implantação, use uma exceção **temporária**, amarrada ao host e ao usuário de instalação, e remova-a na limpeza final.

## 4.3 Retenção

| O quê | Quanto tempo | Como |
|---|---|---|
| Índices pesquisáveis (painel) | 90 dias | Política ISM `deploy/retencao/ism-retencao-90d.json` |
| Arquivos compactados do Wazuh | 1 ano | `deploy/retencao/cron-retencao-logs` |

Sem isso, o disco enche em semanas, porque o syslog do firewall é o maior volume.

## 4.4 Checklist depois de cada ajuste

1. `wazuh-logtest` com uma linha real do log (quando a fonte permitir).
2. `systemctl restart wazuh-manager` e confirmar que ele voltou (`systemctl is-active wazuh-manager`).
3. Esperar um ciclo do ruído (ex.: 5 a 10 min) e contar de novo (4.1).
4. Confirmar que **outro** evento da mesma regra-pai ainda alerta.
