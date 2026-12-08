# Documentação técnica — Sistema de Comunicação Segura
****
## 1. Visão geral

O projeto implementa uma simulação de troca de mensagens entre Alice e Bob. O
fluxo combina criptografia híbrida, resumo criptográfico, assinatura digital e
certificados simulados:

- **AES-256-GCM** cifra e autentica o conteúdo da mensagem;
- **RSA-OAEP com SHA-256** protege a chave AES para o destinatário;
- **SHA-256** produz um resumo da mensagem em texto claro;
- **RSA-PSS com SHA-256** autentica o remetente e vincula a assinatura à
  mensagem e aos papéis de remetente e destinatário;
- um **certificado JSON assinado por uma CA local** associa uma identidade à
  respectiva chave pública RSA.

As sessões são iniciadas separadamente:

```text
python main.py Alice
python main.py Bob
```

O canal de comunicação simulado é a pasta `mensagens/`. Não há servidor,
conexão TCP ou comunicação de rede: cada mensagem é gravada como um arquivo
JSON e lida pela outra sessão.

**Aluno:** Felipe Rodrigo Ferreira
**RA** 2580519
## 2. Arquitetura e arquivos

| Arquivo/pasta | Responsabilidade |
|---|---|
| `main.py` | Interface CLI, criação e validação dos pacotes, fila de mensagens |
| `crypto_utils.py` | Primitivas e operações AES-GCM, RSA-OAEP, SHA-256 e RSA-PSS |
| `certificates.py` | Geração de pares RSA, emissão e validação dos certificados |
| `ca_keys/` | Chaves da Autoridade Certificadora local |
| `alice_keys/` | Chaves e certificado de Alice |
| `bob_keys/` | Chaves e certificado de Bob |
| `mensagens/` | Pacotes JSON aguardando processamento |
| `mensagens/arquivadas/` | Pacotes processados com sucesso |
| `test_main.py` | Testes de envio, recebimento, fila e rejeição de pacotes inválidos |
| `requirements.txt` | Dependência Python `cryptography` |

O programa localiza os caminhos relativos ao diretório de `main.py`, por meio
de `ROOT_DIR`. Assim, sua execução não depende de qual diretório estava ativo
no terminal.

## 3. Identidades, chaves e certificados

### 3.1 Pares de chaves

`generate_key_pair` cria uma chave RSA de 3072 bits com expoente público
65537 e grava o par em formato PEM:

- `private.pem`: chave privada PKCS#8, sem senha;
- `public.pem`: chave pública SubjectPublicKeyInfo.

O código restringe a permissão Unix da chave privada ao proprietário (`0600`).
A geração interrompe se os arquivos de chave já existirem, evitando
sobrescrevê-los acidentalmente.

As chaves são criadas previamente para Alice, Bob e CA. O sistema não negocia
nem troca pares RSA durante a conversa. Certificados e chaves são
pré-provisionados nas pastas locais.

### 3.2 Emissão do certificado

O certificado simulado é um objeto JSON com estes dados:

```json
{
  "subject": "Alice",
  "issuer": "CA Local",
  "public_key_pem": "-----BEGIN PUBLIC KEY-----...",
  "not_before": "data/hora UTC",
  "not_after": "data/hora UTC",
  "signature": "assinatura Base64 da CA"
}
```

O emissor constrói primeiro os campos do certificado, sem `signature`.
`to_canonical_json` serializa os campos ordenados por chave, sem espaços
variáveis, em UTF-8. Essa forma canônica garante que a CA e quem valida o
certificado assinem/verifiquem os mesmos bytes. A assinatura é feita com a
chave privada da CA usando RSA-PSS e SHA-256 e é codificada em Base64 para
armazenamento JSON.

### 3.3 Validação do certificado

O aplicativo:

1. lê o JSON do certificado;
2. exige que o emissor seja `CA Local`;
3. valida a assinatura com a chave pública confiável da CA;
4. verifica se o `subject` corresponde ao usuário esperado;
5. verifica se o instante atual está entre `not_before` e `not_after`;
6. obtém a chave pública do certificado somente depois da validação.

A chave pública da CA funciona como âncora de confiança local. Um JSON por si
só não prova a identidade: a assinatura da CA é o que protege a associação
entre nome e chave pública.

## 4. Formato do pacote de mensagem

Cada pacote transportado pela pasta compartilhada tem exatamente estes campos:

| Campo | Tipo JSON | Conteúdo |
|---|---|---|
| `sender` | string | Identidade do remetente (`Alice` ou `Bob`) |
| `recipient` | string | Identidade do destinatário |
| `nonce` | string Base64 | Nonce AES-GCM de 12 bytes |
| `ciphertext` | string Base64 | Mensagem cifrada e tag de autenticação GCM |
| `wrapped_key` | string Base64 | Chave AES cifrada com RSA-OAEP do destinatário |
| `sha256` | string hexadecimal | SHA-256 da mensagem em texto claro |
| `signature` | string Base64 | Assinatura RSA-PSS do remetente |

Os campos binários são codificados em Base64 porque JSON representa texto, não
bytes arbitrários. Nenhuma chave privada é incluída no pacote. O certificado
também não é enviado com cada pacote: as sessões consultam os certificados
pré-provisionados localmente.

## 5. Fluxo de envio

Para enviar uma mensagem de `sender` a `recipient`, `create_packet` executa:

1. **Validação dos papéis:** confirma que remetente e destinatário existem e
   são diferentes.
2. **Validação dos certificados:** valida o certificado do remetente e o do
   destinatário com a chave pública local da CA.
3. **Geração da chave de mensagem:** `encrypt_message` gera uma chave AES de
   256 bits e um nonce aleatório de 12 bytes.
4. **Cifragem:** AES-GCM cifra a mensagem codificada em UTF-8. A saída inclui a
   tag de autenticação do modo GCM.
5. **Proteção da chave AES:** `wrap_symmetric_key` cifra a chave AES com a
   chave pública RSA do destinatário, usando OAEP, MGF1-SHA-256 e SHA-256.
6. **Resumo:** `sha256_message` calcula SHA-256 dos bytes UTF-8 da mensagem
   original e retorna o resumo hexadecimal.
7. **Assinatura:** o remetente assina com sua chave privada RSA-PSS-SHA-256 o
   JSON canônico que contém remetente, destinatário e mensagem.
8. **Serialização e gravação:** os bytes são codificados em Base64 e todos os
   campos são montados no pacote JSON.

`save_packet` cria um nome aleatório com UUID. Escreve primeiro num arquivo
temporário dentro de `mensagens/`, força a escrita dos dados e depois renomeia
o arquivo para `pacote-<uuid>.json`. A renomeação evita que o destinatário veja
um arquivo final parcialmente escrito.

## 6. Fluxo de recepção e validação

`load_pending_packets` percorre os arquivos `pacote-*.json` e seleciona os
endereçados ao usuário ativo. O programa então processa cada pacote:

1. **Estrutura:** exige o conjunto esperado de campos e verifica os tipos.
2. **Papéis:** valida remetente e destinatário, e confirma que o pacote é para
   o usuário ativo.
3. **Certificado do remetente:** valida emissor, assinatura da CA, identidade
   e validade temporal antes de confiar na chave pública.
4. **Decodificação:** converte nonce, cifra, chave protegida e assinatura de
   Base64 para bytes.
5. **Recuperação da chave AES:** o destinatário usa a própria chave privada
   RSA para desfazer RSA-OAEP e recuperar a chave simétrica.
6. **Descriptografia autenticada:** AES-GCM valida a tag e descriptografa.
   Alterar ciphertext, nonce ou chave normalmente faz essa operação falhar.
7. **Verificação do resumo:** calcula SHA-256 novamente e compara com o campo
   recebido.
8. **Verificação da assinatura:** verifica a assinatura usando a chave pública
   autenticada pelo certificado do remetente. O conteúdo assinado inclui
   remetente, destinatário e mensagem.
9. **Aceitação:** somente após todas as verificações a mensagem é exibida e o
   pacote é movido para `mensagens/arquivadas/`.

Se uma verificação de integridade/autenticidade falhar, o programa exibe um
alerta de pacote adulterado ou corrompido, não apresenta o texto claro e deixa
o arquivo na fila para inspeção. Erros de leitura, certificado ou estrutura
também causam rejeição, com a mensagem de erro correspondente.

## 7. O papel de cada mecanismo

### AES-256-GCM

É a cifra simétrica usada para o conteúdo. A mesma chave cifra e decifra. GCM
fornece confidencialidade e autenticação do ciphertext. Cada mensagem recebe
uma chave AES nova; o nonce é transmitido junto do ciphertext e não precisa
ser secreto. Com uma mesma chave, um nonce GCM não deve ser reutilizado.

### RSA-OAEP

RSA não cifra diretamente a mensagem inteira. Ele protege apenas a pequena
chave AES. A chave pública do destinatário cifra a chave AES; somente a chave
privada correspondente consegue recuperá-la. OAEP utiliza SHA-256 e MGF1 com
SHA-256.

### SHA-256

O resumo permite detectar uma diferença entre a mensagem recuperada e o
resumo transportado. SHA-256 sozinho não autentica o remetente: um atacante
poderia recalcular um hash de dados alterados. Neste sistema, a autenticidade
vem da assinatura digital e a autenticação de ciphertext vem do AES-GCM.
O resumo separado é mantido para cumprir e demonstrar o requisito explícito
do trabalho.

### Assinatura RSA-PSS

O remetente assina a representação canônica de remetente, destinatário e
mensagem usando a chave privada RSA. O destinatário verifica a assinatura com
a chave pública do certificado validado. Isso autentica a autoria segundo a
confiança depositada na CA e detecta alterações no conteúdo assinado.

### Certificado simulado

O certificado liga uma identidade a uma chave pública por meio da assinatura
da CA. Não é um certificado X.509 nem uma infraestrutura PKI de produção; é
um JSON didático com assinatura e verificação implementadas no projeto.


## 8. Interface e execução

O programa aceita somente `Alice` ou `Bob` como identidade inicial e oferece
um menu para enviar mensagem, verificar a caixa de entrada ou sair:

```bash
source .venv/bin/activate
python main.py Alice
```

Em outro terminal, execute `python main.py Bob`. Ambos devem usar a mesma
pasta `mensagens/` para simular a caixa compartilhada.

