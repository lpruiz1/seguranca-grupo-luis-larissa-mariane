# Relatório de Validação Cruzada de Ferramentas Criptográficas

## 1. Identificação

| Campo | Informação |
|---|---|
| **Grupo Avaliador** | Grupo 06 — Luis Phillipe, Larissa Savino e Mariane dos Santos |
| **Repositório Avaliador** | https://github.com/lpruiz1/seguranca-grupo-luis-larissa-mariane |
| **Grupo Avaliado** | Grupo 08 — Washington da Cunha, Gabriel Yepez e Caua Bernardo |
| **Repositório Avaliado** | https://github.com/ferreiraashi/Krypto |
| **Commit Avaliado** | `32e2191` (`docs: add README instructions and technical report`) |
| **Data de Execução** | 01/12/2026 |

---

## 2. Ambiente de Testes e Reprodutibilidade

Os testes foram executados seguindo estritamente as instruções do `README.md` do repositório avaliado, sem qualquer alteração no código-fonte original.

- **Sistema Operacional:** macOS 27.2.1 (Build `26B131`)
- **Arquitetura:** `arm64` (Apple Silicon)
- **Compilador / Runtime:** `go version go1.27.4 darwin/arm64`
- **Ferramentas Auxiliares:** `shasum -a 256` (nativo macOS) e implementação própria em Python (`cryptography` / Ed25519) para o teste de interoperabilidade.

### 2.1. Comandos de Compilação e Execução

```bash
go build -o seguranca .
./seguranca --help
```

### 2.2. Arquivos de Contexto

- **Versão avaliada:** evidencias/versao_avaliada.txt
- **Ambiente de execução:** evidencias/ambiente.txt
- **Script de reprodução (T02–T07):** evidencias/rodar_testes.sh

---

## 3. Resultados dos Testes (T01 a T08)

A tabela abaixo apresenta os resultados obtidos durante a execução dos oito casos de teste.

| ID | Caso de Teste | Resultado | Código de Saída | Evidência / Artefatos |
|---|---|---|---|---|
| T01 | Instalação e execução inicial (`go build` e `--help`) | AP | 0 | evidencias/t01_instalacao.txt |
| T02 | Cálculo SHA-256 comparado com `shasum -a 256` (`304a67f0...5a5b3`) | AP | 0 | evidencias/t02_a_t07_execucao.txt |
| T03 | Verificação de integridade (`check`) no arquivo íntegro vs. alterado (+1 byte) | AP | 0 / 1 | evidencias/t02_a_t07_execucao.txt |
| T04 | Geração de par de chaves Ed25519 em formato PEM (PKCS#8 e SPKI) | AP | 0 | evidencias/chave_priv_A.pem, evidencias/chave_pub_A.pem
| T05 | Assinatura digital (64 bytes binários) e verificação no arquivo original | AP | 0 | evidencias/assinatura_A.sig, evidencias/t02_a_t07_execucao.txt |
| T06 | Rejeição da assinatura após alteração de 1 byte no documento | AP | 1 | evidencias/doc_modificado.txt, evidencias/t02_a_t07_execucao.txt |
| T07 | Rejeição da assinatura ao verificar com uma chave pública distinta (Par B) | AP | 1 | evidencias/chave_pub_B.pem, evidencias/t02_a_t07_execucao.txt |
| T08 | Interoperabilidade: verificação de assinatura (64 B) gerada pela ferramenta do grupo avaliador | AP | 0 | evidencias/t08_interoperabilidade.txt, evidencias/assinatura_meu_grupo.sig |

---

## 4. Detalhamento Técnico das Execuções

### 4.1. Integridade (T02 e T03)

O hash gerado para `doc_original.txt`:

```text
304a67f065d3c3e97122faea097e269bc8b90e2c7f0136ad340208bf8795a5b3
```

Coincidiu exatamente com a saída de referência do sistema operacional, obtida por meio do comando `shasum -a 256`.

Ao acrescentar 1 byte ao arquivo `doc_modificado.txt`, o comando `check` detectou a divergência:

```text
84e66962...6d3e
```

A operação retornou código de saída `1`, confirmando a detecção da alteração no conteúdo do arquivo.

### 4.2. Geração de Chaves e Assinatura (T04 a T07)

As chaves foram exportadas nos padrões PEM:

- **PKCS#8:** `-----BEGIN PRIVATE KEY-----`
- **SubjectPublicKeyInfo (SPKI):** `-----BEGIN PUBLIC KEY-----`

As assinaturas digitais geradas possuem exatamente 64 bytes binários.

Foram realizados testes para validar a integridade e a autenticidade das assinaturas:

- **T05:** A assinatura foi verificada com sucesso utilizando o arquivo original.
- **T06:** A adulteração de 1 byte no documento resultou na rejeição da assinatura.
- **T07:** A substituição da chave pública por uma chave distinta (Par B) também resultou na rejeição da assinatura.

Nos testes T06 e T07, a ferramenta retornou código de saída `1`, indicando corretamente a falha na validação.

### 4.3. Interoperabilidade Cruzada (T08)

Utilizando a ferramenta CLI desenvolvida pelo grupo avaliador (implementada em Python), foi gerado um par de chaves Ed25519 no formato SPKI PEM:

- **Chave pública:** `pub_meu_grupo.pem`
- **Assinatura digital:** `assinatura_meu_grupo.sig` (64 bytes)

A assinatura foi produzida a partir dos bytes brutos de `doc_original.txt`.

Em seguida, o binário avaliado (`./seguranca verify`) foi utilizado para validar a assinatura gerada externamente.

O resultado obtido foi:

```text
ASSINATURA VÁLIDA
```

A operação foi concluída sem erros, retornando código de saída `0`.

Esse resultado confirma a compatibilidade entre as implementações e a aderência ao contrato de interoperabilidade Ed25519 puro.

---

## 5. Conclusão

Com base nos resultados obtidos nos oito casos de teste (T01 a T08), a ferramenta criptográfica desenvolvida pelo Grupo 08 apresentou comportamento esperado em todos os cenários avaliados.

Foram validadas:

- A instalação, compilação e execução inicial da ferramenta.
- A geração e comparação de hashes SHA-256.
- A detecção de alterações em arquivos por meio da verificação de integridade.
- A geração de chaves Ed25519 nos formatos PEM PKCS#8 e SPKI.
- A geração e validação de assinaturas digitais.
- A rejeição de assinaturas diante de documentos adulterados ou chaves públicas incompatíveis.
- A interoperabilidade entre implementações independentes de Ed25519.

Todos os oito casos de teste foram aprovados (AP), demonstrando que as funcionalidades avaliadas atenderam aos requisitos esperados durante a validação cruzada.