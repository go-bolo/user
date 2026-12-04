# Plano de remediação de segurança — dezembro de 2026

**Origem:** [Relatório de análise de segurança](security-audit-2026-12.md), de 2026-12-04.  
**Executor previsto:** GPT-6 Luna fast.  
**Escopo:** módulo `github.com/go-bolo/user`; não inclui deploy nem acesso à produção.

## Como executar

- Trabalhe na ordem abaixo, uma etapa por vez. Antes de editar, leia os arquivos citados e preserve os contratos necessários aos consumidores. Faça a menor correção segura; não transforme este plano em uma refatoração geral.
- Os testes `TestSecurityReproduction_*` em `AuthController_test.go` e `SecurityFindings_test.go` **passam quando a vulnerabilidade existe**. Para cada achado, substitua a asserção de reprodução por regressão que exija a proteção; não os apague sem cobertura equivalente. Use os helpers de testes existentes (SQLite em memória, `miniredis`, router HTTP).
- Após cada etapa, execute os testes afetados e depois `go test ./...`. Se falharem, corrija antes de avançar; registre qualquer bloqueio e não declare o achado corrigido. Ao terminar, execute `go test ./... -count=1` e `go test ./... -run '^TestSecurityReproduction_' -count=1` **somente se o prefixo original tiver sido mantido**; o resultado esperado agora deve ser seguro, não a reprodução da falha.
- Não inclua tokens, senhas, URLs de reset nem valores de cookies em logs, fixtures persistidas ou relatórios de execução. Mudanças operacionais listadas ao final exigem acesso e responsável pela aplicação consumidora; não alegue tê-las executado a partir deste módulo.

## 1. SEC-01 — impedir escalada de roles (crítica; primeiro bloqueador)

**Código:** `Controller.go` (`Create`, `Update`, `UpdateUserRoles`), `models/UserModel.go`; testes em `AuthController_test.go`.

- [x] Trocar o bind de `UserModel` em `Create`/`Update` por entrada de escrita com lista explícita de campos editáveis. Aplicar somente os campos autorizados ao modelo já carregado; **nunca** copiar `roles`, `rolesText`, `id`, `active`, `blocked` ou outros campos de privilégio/identidade a partir do CRUD genérico. Não confiar em omissão de tags JSON nem em validação feita pelo cliente. Evitar que um `Save` posterior persista valores privilegiados vindos do corpo. Manter `POST /acl/user/:userID/roles` como caminho exclusivo de alteração de roles e sua checagem de `IsAuthenticated` + `manage_users`.
- [x] Como `TestSecurityReproduction_UserCanAssignOwnAdminRoleThroughGenericUpdate` não está presente nesta árvore, adicionar `TestGenericUserWritesIgnorePrivilegedFields`: o usuário com apenas `update_user` não pode persistir `administrator`; um campo de perfil autorizado ainda deve atualizar. Cobrir `PATCH` próprio e de outro usuário permitido, `POST /api/user`, campos privilegiados em combinações com campos legítimos, e ACL sem autenticação (401), sem permissão (403) e com `manage_users` (sucesso). Para payload privilegiado, ignorar sem alteração persistida.
- **Validação SEC-01:** `go test . -run '^TestGenericUserWritesIgnorePrivilegedFields$' -count=1 -v` — passou. `go test ./... -count=1` — passou em todos os pacotes. O teste HTTP confirmou que `PATCH` próprio/de terceiro e `POST /api/user` aceitam a alteração de perfil, mas não persistem roles, identidade ou estado privilegiado enviados no payload; ACL respondeu 401 sem autenticação, 403 sem `manage_users` e permitiu alteração com a permissão.

## 2. SEC-05 — eliminar vazamento de token em logs (alta)

**Código:** `AuthController.go` (`ForgotPassword_RequestWithIdentifier`, `ForgotPassword_ResetPage`, `ForgotPassword_Process`, `SendRequestResetPasswordEmail`); teste em `SecurityFindings_test.go`.

- [x] Remover `resetTokenURL` do log de falha de envio e a concatenação de token em `HTTPError.Internal`. Os logs de criação/envio não registram mais os erros crus do provedor, que podem conter a URL/token; erros devolvidos pela criação do e-mail são genéricos. A entrega autorizada do token por e-mail foi preservada.
- [x] Adicionar regressões para token inválido nos fluxos de página e API, verificando erro interno sem token; capturar os logs quando o envio está indisponível e confirmar ausência do token/URL; confirmar que token válido altera a senha e é consumido. A árvore não contém `SecurityFindings_test.go` nem os testes de reprodução citados pelo plano.
- **Validação SEC-05:** `go test . -run '^TestForgotPassword(InvalidTokenDoesNotLeak|EmailUnavailableDoesNotLogResetToken|ValidTokenResetsPassword)$' -count=1 -v` — passou nos três testes. `go test ./...` — passou em todos os pacotes.
- **Ressalva SEC-05:** a captura automatizada cobre a indisponibilidade por ausência de plugin de e-mail, não um servidor SMTP/provedor externo real; erros do provedor não são registrados crus pelo código deste módulo. A auditoria histórica permanece inalterada.

## 3. SEC-02 — cookie de sessão seguro (alta)

**Código:** `helpers/session_helpers.go`, `session.go`, `auth_session.go`; testes de helper e HTTP em `SecurityFindings_test.go`.

- [x] Definir `HttpOnly=true` não sobrescrevível, `SameSite=Lax` e `Secure=true` em produção no objeto central aplicado por todos os salvamentos. A detecção segue `GO_ENV`, usada também pelo `bolo.RequestContext.ENV`. A store `redisstore/v9` é compatível com `gorilla/sessions` e serializa esses atributos nas respostas. `/` permanece o path padrão porque os fluxos usam `/login`, `/logout`, `/auth/*` e `/api/v2/auth/*`; `SITE_SESSION_PATH` continua disponível sem ampliar o padrão.
- [x] Testar login, GET autenticado com re-save, logout e cookie obsoleto expirado em produção com `SITE_SESSION_HTTP_ONLY=false`; todos emitiram `HttpOnly`, `Secure`, `SameSite=Lax` e `Path=/`, incluindo expiração. Testar login em desenvolvimento HTTP: `HttpOnly` e `SameSite=Lax` permanecem e `Secure` fica desativado para manter HTTP local funcional. O teste original `GetSessionOptions` citado em `SecurityFindings_test.go` não existe nesta árvore; cobertura equivalente adicionada em `AuthController_test.go`.
- **Validação SEC-02:** `go test . -run '^TestSessionCookie(SecurityAcrossLifecycle|RemainsUsableOverDevelopmentHTTP)$' -count=1` — passou. `go test ./...` — passou em todos os pacotes.
- **Ressalva SEC-02:** clientes consumidores que dependam de cookie cross-site com `SameSite=None` precisam de decisão explícita do host e teste de integração; não foi observada nem presumida essa necessidade nesta biblioteca.

## 4. SEC-03 — limitar tentativas em ambos os logins (alta)

**Código:** `security/loginThrottle.go`, `SessionController.go`, `oauth2_password/handlers.go`; testes em `security/loginThrottle_test.go` e `SecurityFindings_test.go`.

- [ ] Corrigir a primitiva antes de conectá-la: primeiro erro conta como 1; limiar configurado por `MaxErrors` (não literal `3`); bloqueio expira após janela definida; `CanLogin` não muta contador; usar `DBWriter` para escrita e propagar erros de Redis (hoje são engolidos). Evitar corrida de read-modify-write: usar operação atômica em Redis para contador/TTL, sem depender de memória por processo. Instanciar/reutilizar a limitação sem abrir clientes Redis por tentativa; fechar clientes próprios no ciclo de vida apropriado.
- [ ] Checar limite **antes** de verificar senha em `POST /login` e `POST /auth/grant-password/authenticate`; registrar falha para credencial incorreta, usuário inexistente e ausência de senha, e limpar apenas após sucesso real. Cobrir tanto identificador normalizado (conta, inclusive desconhecida) quanto IP para mitigar força bruta direcionada e password spraying. Tratar `RealIP` somente conforme configuração de proxies confiáveis do host; não aceitar `X-Forwarded-For` arbitrário como identidade confiável. Não criar diferenças de resposta que revelem existência da conta. Em erro de Redis, não permitir autenticação ilimitada silenciosamente; estabelecer tratamento explícito e testado (preferir indisponibilidade temporária/fail-closed).
- [ ] Converter teste OAuth2 de cinco falhas para exigir limitação a partir do limiar; adicionar teste de `/login`, recuperação após TTL, reset após sucesso, conta inexistente, IP diferente, falha do storage e tentativas concorrentes. Usar `miniredis`/mocks sem Redis externo e sem sleeps reais.

## 5. SEC-04 — política de senha nos pontos de escrita (alta)

**Código:** `AuthController.go` (`SetPasswordBody`, `ChangeOwnPasswordBody`, `ForgotPassword_Process_RequestBody`) e, se preciso, validação reutilizada pelos handlers; testes em `SecurityFindings_test.go`.

- [ ] Aplicar a mesma política a troca própria HTML/API, definição administrativa (ambos os aliases) e reset: mínimo de **12 caracteres**, permitir frases-senha e impedir senhas comuns/comprometidas com mecanismo mantido e testável. Não impor regras arbitrárias de composição. Considerar o limite efetivo de **72 bytes do bcrypt**: rejeitar entradas acima desse limite com erro claro, ou definir migração de hashing antes de aceitá-las; não truncar silenciosamente. A política vale somente para senha nova, não para autenticação de senhas existentes, que continuam válidas até troca/reset.
- [ ] Converter o teste que aceitava `abc` em rejeição sem alteração de hash; testar cada fluxo, limites 11/12 caracteres, senha longa dentro do limite em bytes, entrada acima de 72 bytes, senha comum e confirmação divergente. Confirmar que uma senha forte é gravada e autentica.

## 6. SEC-06 — restringir redirecionamento após reset (média)

**Código:** `AuthController.go` (`ForgotPassword_Process`); teste em `SecurityFindings_test.go`.

- [ ] Manter o nome de campo existente `redirectOnSucess` para não quebrar clientes, mas aceitar **somente caminho local iniciado por uma única `/`**; rejeitar URL absoluta, `//host`, barras invertidas, caracteres de controle e formas ambíguas que o navegador interprete como origem externa. Validar o destino **antes** de gravar a senha ou consumir o token; responder 400 ao destino inválido. Sem destino, manter JSON 200.
- [ ] Converter a reprodução para exigir ausência de `Location` externo, senha original inalterada e token ainda utilizável após destino rejeitado. Testar `https://attacker.example`, `//host`, `javascript:`, variantes com `\\`/CRLF, caminho local válido e ausência de redirecionamento.

## 7. SEC-07 — restringir metadados ACL (baixa)

**Código:** `Controller.go` (`GetUserRolesAndPermissions`), `UserPlugin.go`; teste em `SecurityFindings_test.go`.

- [ ] Adotar padrão conservador: exigir `IsAuthenticated` e `manage_users` no próprio handler antes de devolver `RolesList`; não confiar apenas na configuração da rota. Se o host confirmar necessidade de exposição pública, documentar essa decisão e limitar o payload, em vez de deixar o endpoint implicitamente aberto.
- [ ] Converter o teste anônimo para exigir 401 e ausência de roles; testar usuário sem permissão (403) e administrador (200 com apenas os metadados necessários).

## 8. Encerramento e operação

- [ ] Executar suite completa e revisar testes antigos que esperavam os comportamentos inseguros (inclusive snapshots e `security/loginThrottle_test.go`); atualizar documentação de contratos/configuração em `docs/authentication/spec.md` e guias afetados. Confirmar por testes HTTP que as sete regressões agora provam bloqueio, não reprodução; registrar comandos/resultados e qualquer ressalva.
- [ ] Entregar ao operador da aplicação consumidora ações **fora deste módulo**: auditar alterações de roles e contas privilegiadas (SEC-01), remover roles indevidas, revogar sessões/tokens opacos e planejar invalidação de JWTs até expiração ou rotação de chave conforme impacto; procurar URLs/tokens de reset expostos nos logs e backups, limitar acesso/retenção e invalidar tokens suspeitos (SEC-05); validar TLS/proxies confiáveis, cookies e limites de Redis no deploy (SEC-02/03); avaliar impacto de bloqueio de ACL e da nova política de senha nos clientes (SEC-04/07). Não publicar credenciais ou tokens no registro dessa revisão.

**Conclusão exigida:** apresentar status individual SEC-01…SEC-07, testes executados e falhas restantes; distinguir correção em código de ações operacionais ainda pendentes. O relatório de auditoria documenta o estado anterior e não deve ser reescrito como se a produção estivesse corrigida.
