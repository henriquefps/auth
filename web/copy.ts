// Every string of the web components, English (default) and pt-BR, from the app's name. An app overrides any of them with the
// components' `copy` prop (a partial of these objects).
export type Lang = 'en' | 'pt-BR'

export function signInCopy(app: string, lang: Lang) {
  return lang === 'en' ? {
    eyebrow: 'Sign in', title: `Sign in to ${app}`, text: 'Use your Google account or get a sign-in link by e-mail.',
    google: 'Continue with Google', googleBusy: 'Opening Google…', or: 'or',
    emailLabel: 'E-mail', emailPlaceholder: 'you@example.com', emailSubmit: 'Get a sign-in link', emailBusy: 'Sending…',
    checking: 'Checking that you are a person…', checkFailed: 'We could not check that you are a person. Try again.',
    checkUnavailable: 'The check did not load. Check your connection and reload the page.',
    invalidEmail: 'Check the e-mail: something seems to be missing.', tooMany: 'Too many attempts. Wait a little and try again.',
    dailyLimit: 'No more links can be sent today. Try later or use Google.', unavailable: 'Could not send now. Try again in a few minutes.',
    error: 'Something went wrong. Try again.', googleError: 'Could not sign in with Google. Try again.', googleClosed: 'The Google window was closed before it finished.',
    devTitle: 'Development', devButton: 'Sign in as the owner', noAccount: 'No account yet?', interest: 'I want an account',
    sentTitle: 'Check your e-mail', sentText: (email: string) => `If ${email} can sign in to ${app}, a sign-in link is on its way.`,
    sentHint: 'The link works once and for 15 minutes. Not there? Look in spam or promotions.', again: 'Use another e-mail',
    linkTitle: 'Confirm sign-in', linkText: `Tap the button to sign in to ${app} on this device.`, linkButton: `Sign in to ${app}`, linkBusy: 'Signing in…',
    invalidTitle: 'This link is no longer valid', invalidText: 'It was already used, is older than 15 minutes or is incomplete. Ask for a new one.',
    newLink: 'Ask for a new link', missing: 'This address has no sign-in link.',
    notInvitedEyebrow: 'Invite', notInvitedTitle: 'Sign-up is by invite for now', notInvitedText: `${app} is letting people in a few at a time, by invite. Ask for an invite and sign in with the same e-mail later.`,
    ask: 'Ask for an invite', askSubject: `Invite to ${app}`, other: 'Sign in with another account',
    disabledTitle: 'This account is disabled', disabledText: 'If you think this is a mistake, talk to us.', contact: 'Talk to us',
  } : {
    eyebrow: 'Entrar', title: `Entrar no ${app}`, text: 'Use sua conta Google ou receba um link de acesso no seu e-mail.',
    google: 'Continuar com Google', googleBusy: 'Abrindo o Google…', or: 'ou',
    emailLabel: 'E-mail', emailPlaceholder: 'voce@exemplo.com', emailSubmit: 'Receber link de acesso', emailBusy: 'Enviando…',
    checking: 'Confirmando que você é uma pessoa…', checkFailed: 'Não deu para confirmar que você é uma pessoa. Tente de novo.',
    checkUnavailable: 'A verificação não carregou. Confira a conexão e recarregue a página.',
    invalidEmail: 'Confira o e-mail: parece que falta alguma coisa.', tooMany: 'Muitas tentativas. Espere um pouco e tente de novo.',
    dailyLimit: 'Não dá para enviar mais links hoje. Tente mais tarde ou entre com o Google.', unavailable: 'Não deu para enviar agora. Tente de novo em alguns minutos.',
    error: 'Algo deu errado. Tente de novo.', googleError: 'Não deu para entrar com o Google. Tente de novo.', googleClosed: 'A janela do Google foi fechada antes de terminar.',
    devTitle: 'Desenvolvimento', devButton: 'Entrar como o dono', noAccount: 'Ainda não tem conta?', interest: 'Tenho interesse em criar minha conta',
    sentTitle: 'Confira o seu e-mail', sentText: (email: string) => `Se ${email} puder entrar no ${app}, você vai receber um link de acesso em instantes.`,
    sentHint: 'O link vale por 15 minutos e funciona uma vez. Não chegou? Olhe a pasta de spam ou promoções.', again: 'Usar outro e-mail',
    linkTitle: 'Confirmar entrada', linkText: `Toque no botão para entrar no ${app} neste aparelho.`, linkButton: `Entrar no ${app}`, linkBusy: 'Entrando…',
    invalidTitle: 'Este link não vale mais', invalidText: 'Ele já foi usado, passou de 15 minutos ou está incompleto. Peça um link novo.',
    newLink: 'Pedir um link novo', missing: 'Este endereço não tem um link de acesso.',
    notInvitedEyebrow: 'Convite', notInvitedTitle: 'Ainda não temos acesso aberto', notInvitedText: `O ${app} está recebendo pessoas aos poucos, por convite. Peça um convite e entre com o mesmo e-mail depois.`,
    ask: 'Pedir um convite', askSubject: `Convite para o ${app}`, other: 'Entrar com outra conta',
    disabledTitle: 'Esta conta está desativada', disabledText: 'Se você acha que é um engano, fale com a gente.', contact: 'Falar com a gente',
  }
}
export type SignInCopy = ReturnType<typeof signInCopy>

export function interestCopy(app: string, lang: Lang) {
  return lang === 'en' ? {
    eyebrow: 'Waiting list', title: 'I want an account', text: `${app} is letting people in a few at a time. Leave your e-mail: the invite goes there when there is room.`,
    emailLabel: 'E-mail', emailPlaceholder: 'you@example.com', submit: 'Let me know', busy: 'Sending…',
    checking: 'Checking that you are a person…', checkFailed: 'We could not check that you are a person. Try again.',
    checkUnavailable: 'The check did not load. Check your connection and reload the page.', invalidEmail: 'Check the e-mail: something seems to be missing.',
    tooMany: 'Too many attempts. Wait a little and try again.', unavailable: 'Could not send now. Try again in a few minutes.', error: 'Something went wrong. Try again.',
    doneTitle: 'Got it', doneText: 'When there is room, the invite comes by e-mail. If you already have an account, just sign in.',
    privacy: 'We keep only the e-mail and the date, until the invite or for up to 180 days.', signIn: 'I already have an account',
  } : {
    eyebrow: 'Lista de interesse', title: 'Tenho interesse em criar minha conta', text: `O ${app} está recebendo pessoas aos poucos. Deixe seu e-mail: quando abrirmos uma vaga, o convite chega nele.`,
    emailLabel: 'E-mail', emailPlaceholder: 'voce@exemplo.com', submit: 'Quero ser avisado', busy: 'Enviando…',
    checking: 'Confirmando que você é uma pessoa…', checkFailed: 'Não deu para confirmar que você é uma pessoa. Tente de novo.',
    checkUnavailable: 'A verificação não carregou. Confira a conexão e recarregue a página.', invalidEmail: 'Confira o e-mail: parece que falta alguma coisa.',
    tooMany: 'Muitas tentativas. Espere um pouco e tente de novo.', unavailable: 'Não deu para enviar agora. Tente de novo em alguns minutos.', error: 'Algo deu errado. Tente de novo.',
    doneTitle: 'Recebemos seu interesse', doneText: 'Quando houver uma vaga, o convite chega por e-mail. Se você já tem conta, é só entrar.',
    privacy: 'Guardamos só o e-mail e a data, até o convite ou por até 180 dias.', signIn: 'Já tenho conta',
  }
}
export type InterestCopy = ReturnType<typeof interestCopy>

export function accountCopy(lang: Lang) {
  return lang === 'en' ? {
    signOutAll: 'Sign out everywhere', signOutAllText: 'Every device signed in to this account is signed out, this one included.',
    signOutAllConfirm: 'Sign out of every device, this one included?',
    deleteTitle: 'Delete my account', deleteText: 'Your account and everything in it are deleted for good. Type your e-mail to confirm.',
    deleteButton: 'Delete my account for good', confirmLabel: 'Your e-mail', mismatch: 'Type the e-mail of this account.',
    lastAdmin: 'You are the only admin: make someone else admin first.', error: 'Something went wrong. Try again.', busy: 'Working…', cancel: 'Cancel',
  } : {
    signOutAll: 'Sair de todos os aparelhos', signOutAllText: 'Todos os aparelhos com esta conta saem, este também.',
    signOutAllConfirm: 'Sair de todos os aparelhos, este também?',
    deleteTitle: 'Apagar minha conta', deleteText: 'Sua conta e tudo o que há nela são apagados para sempre. Digite seu e-mail para confirmar.',
    deleteButton: 'Apagar minha conta para sempre', confirmLabel: 'Seu e-mail', mismatch: 'Digite o e-mail desta conta.',
    lastAdmin: 'Você é a única pessoa admin: torne outra pessoa admin antes.', error: 'Algo deu errado. Tente de novo.', busy: 'Aguarde…', cancel: 'Cancelar',
  }
}
export type AccountCopy = ReturnType<typeof accountCopy>

export function adminCopy(lang: Lang) {
  return lang === 'en' ? {
    users: 'People', email: 'E-mail', role: 'Role', admin: 'Admin', user: 'Person', created: 'Since', lastSeen: 'Last seen', sessions: 'Devices',
    disable: 'Disable', enable: 'Enable', disabled: 'Disabled', you: 'you', prev: 'Previous', next: 'Next', page: (p: number, n: number) => `Page ${p} of ${n}`,
    signup: 'Who can create an account', inviteOnly: 'By invite only', open: 'Anyone with a verified e-mail', cap: 'Sign-in e-mails a day', capHint: (sent: number) => `${sent} sent in the last 24 hours`, save: 'Save',
    policyHint: 'By invite: only invited e-mails can create an account; others can ask for an invite. Existing accounts are not affected.',
    capExplain: 'Sign-in links and invite e-mails count. At the cap no more go until the next day; Google sign-in still works. 0: Google only.',
    invites: 'Invites', invite: 'Invite', invitePlaceholder: 'person@example.com', pending: 'Pending', accepted: 'Accepted',
    invitedOn: (date: string) => `Invited ${date}`, by: (email: string) => `by ${email}`, acceptedOn: (date: string) => `Accepted ${date}`, sendEmail: 'Send invite e-mail', resend: 'Send again',
    remove: 'Remove', cancel: 'Cancel', sendWithInvite: 'Send the invite e-mail now',
    openConfirm: 'Open sign-up to anyone with a verified e-mail? No invite will be needed.', openButton: 'Open sign-up',
    added: (email: string) => `${email} is invited.`, addedSent: (email: string) => `${email} is invited and the e-mail is on its way.`,
    removed: 'Removed.', sent: (email: string) => `Invite e-mail sent to ${email}.`, saved: 'Saved.',
    sendAgainAt: (when: string) => `Can be sent again from ${when}`,
    removeInvite: (email: string) => `Remove the invite of ${email}? They can no longer sign up with it.`,
    removeInterest: (email: string) => `Remove ${email} from the waiting list?`,
    emailed: (n: number) => (n === 1 ? 'e-mailed once' : `e-mailed ${n} times`), none: 'Nothing here yet.',
    interest: 'Waiting list', interestCount: (total: number, week: number) => `${total} in all, ${week} in the last 7 days`,
    errors: {
      invalid_email: 'Check the e-mail.', already_member: 'This e-mail already has an account.', already_invited: 'This e-mail is already invited.',
      too_soon: 'An invite e-mail went less than 24 hours ago.', daily_limit: 'The daily e-mail limit is reached.', unavailable: 'E-mail is not configured.',
      send_failed: 'The e-mail provider did not accept the message.', self: 'You cannot disable your own account.', is_admin: 'An admin cannot be disabled.', invalid_cap: 'An integer from 0 to 10000.',
    } as Record<string, string>,
    error: 'Something went wrong. Try again.',
  } : {
    users: 'Pessoas', email: 'E-mail', role: 'Papel', admin: 'Admin', user: 'Pessoa', created: 'Desde', lastSeen: 'Último acesso', sessions: 'Aparelhos',
    disable: 'Desativar', enable: 'Reativar', disabled: 'Desativada', you: 'você', prev: 'Anterior', next: 'Próxima', page: (p: number, n: number) => `Página ${p} de ${n}`,
    signup: 'Quem pode criar conta', inviteOnly: 'Só por convite', open: 'Qualquer pessoa com e-mail verificado', cap: 'E-mails de acesso por dia', capHint: (sent: number) => `${sent} enviados nas últimas 24 horas`, save: 'Salvar',
    policyHint: 'Por convite: só e-mails convidados criam conta; os demais podem pedir um convite. Contas que já existem não mudam.',
    capExplain: 'Contam os links de acesso e os e-mails de convite. No limite, nenhum sai até o dia seguinte; entrar com o Google continua funcionando. 0: só Google.',
    invites: 'Convites', invite: 'Convidar', invitePlaceholder: 'pessoa@exemplo.com', pending: 'Pendentes', accepted: 'Aceitos',
    invitedOn: (date: string) => `Convidado em ${date}`, by: (email: string) => `por ${email}`, acceptedOn: (date: string) => `Aceito em ${date}`, sendEmail: 'Enviar e-mail de convite', resend: 'Enviar de novo',
    remove: 'Remover', cancel: 'Cancelar', sendWithInvite: 'Enviar o e-mail de convite agora',
    openConfirm: 'Abrir o cadastro para qualquer pessoa com e-mail verificado? Não será mais preciso convite.', openButton: 'Abrir cadastro',
    added: (email: string) => `${email} foi convidado.`, addedSent: (email: string) => `${email} foi convidado e o e-mail está a caminho.`,
    removed: 'Removido.', sent: (email: string) => `E-mail de convite enviado para ${email}.`, saved: 'Salvo.',
    sendAgainAt: (when: string) => `Pode ser enviado de novo a partir de ${when}`,
    removeInvite: (email: string) => `Remover o convite de ${email}? Esse e-mail não poderá mais criar conta com ele.`,
    removeInterest: (email: string) => `Remover ${email} da lista de interesse?`,
    emailed: (n: number) => (n === 1 ? 'e-mail enviado uma vez' : `e-mail enviado ${n} vezes`), none: 'Nada aqui ainda.',
    interest: 'Lista de interesse', interestCount: (total: number, week: number) => `${total} no total, ${week} nos últimos 7 dias`,
    errors: {
      invalid_email: 'Confira o e-mail.', already_member: 'Este e-mail já tem conta.', already_invited: 'Este e-mail já foi convidado.',
      too_soon: 'Um e-mail de convite foi enviado há menos de 24 horas.', daily_limit: 'O limite diário de e-mails foi atingido.', unavailable: 'O e-mail não está configurado.',
      send_failed: 'O provedor de e-mail não aceitou a mensagem.', self: 'Você não pode desativar a sua própria conta.', is_admin: 'Uma pessoa admin não pode ser desativada.', invalid_cap: 'Um número inteiro de 0 a 10000.',
    } as Record<string, string>,
    error: 'Algo deu errado. Tente de novo.',
  }
}
export type AdminCopy = ReturnType<typeof adminCopy>
