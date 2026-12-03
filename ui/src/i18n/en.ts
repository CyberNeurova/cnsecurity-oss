// English: the base. Every other language file has the same keys; a missing
// key shows in English. Keep {placeholders} as they are.
import projects from './parts/projects';
import session from './parts/session';
import session2 from './parts/session2';
import findings from './parts/findings';
import settings from './parts/settings';
import steps from './parts/steps';
import menu4 from './parts/menu4';
import shell from './parts/shell';
import dash from './parts/dash';
import proj from './parts/proj';
import triage from './parts/triage';
import pathPart from './parts/path';
import chainPart from './parts/chain';
import scanPart from './parts/scan';
import subsPart from './parts/subs';
import menu3 from './parts/menu3';
import menu2 from './parts/menu2';
import tree2 from './parts/tree2';
import tree from './parts/tree';
import patches from './parts/patches';
import navsec from './parts/navsec';
import report2 from './parts/report2';
import folders from './parts/folders';
import localmodels from './parts/localmodels';
import updates from './parts/updates';
import askPart from './parts/ask';
import files from './parts/files';
import review from './parts/review';
import report from './parts/report';
import graphpick from './parts/graphpick';
import lens from './parts/lens';
import shots from './parts/shots';
import diagram from './parts/diagram';
import stage from './parts/stage';
import methods from './parts/methods';
import chat from './parts/chat';
import helper from './parts/helper';

const base = {
  // Navigation
  'nav.newSession': 'New session',
  'nav.search': 'Search',
  'nav.defensive': 'Defensive',
  'nav.offensive': 'Offensive',
  'nav.research': 'Research',
  'nav.findings': 'Findings',
  'nav.programs': 'Programs',
  'nav.targets': 'Targets',
  'nav.projects': 'Projects',
  'nav.noProjects': 'No projects yet.',
  'nav.offline': 'Offline',
  'nav.offlineHint': "Can't reach the server",
  'nav.settingsHelp': 'Settings and help',

  // Profile menu
  'menu.settings': 'Settings',
  'menu.usage': 'Usage',
  'menu.targets': 'Targets',
  'menu.team': 'Team',
  'menu.language': 'Language',
  'menu.help': 'Get help',
  'menu.emailSupport': 'Email support',
  'menu.telegram': 'Telegram',
  'menu.discord': 'Discord community',
  'menu.upgrade': 'Upgrade plan',
  'menu.billing': 'Billing',
  'menu.research': 'Research and write-ups',
  'menu.logout': 'Log out',

  // Plans
  'plan.free': 'Free plan',
  'plan.starter': 'Starter plan',
  'plan.premium': 'Premium plan',
  'plan.pro': 'Pro plan',
  'plan.pro_max': 'Pro Max plan',
  'plan.company': 'Company plan',
  'plan.upgradeNote': 'CN Security is included with paid CyberNeurova plans. You can look around; actions unlock when you upgrade.',
  'plan.seePlans': 'See plans',

  // Settings
  'set.title': 'Settings',
  'set.group.account': 'Account',
  'set.group.testing': 'Testing',
  'set.group.advanced': 'Advanced',
  'set.general': 'General',
  'set.account': 'Account',
  'set.team': 'Team',
  'set.billing': 'Billing',
  'set.usage': 'Usage',
  'set.targets': 'Targets',
  'set.models': 'Models & keys',
  'set.modelsByServer': 'Models are set by this server for your organisation; there are no keys to add here.',
  'set.logins': 'Saved logins',
  'set.protected': 'Protected sites',
  'set.notifications': 'Notifications',
  'set.diagnostics': 'Diagnostics',
  'set.developer': 'Developer',
  'set.paid': 'Paid',
  'set.paidTitle': 'Needs a paid plan',
  'set.close': 'Close settings',
  'set.theme': 'Theme',
  'set.appearance': 'Appearance',
  'set.system': 'System',
  'set.light': 'Light',
  'set.dark': 'Dark',
  'set.text': 'Text',
  'set.language': 'Language',
  'set.languageHint': 'Also saved to your account.',
  'set.chatFont': 'Chat font',
  'set.default': 'Default',
  'set.mono': 'Monospace',
  'set.textSize': 'Text size',
  'set.small': 'Small',
  'set.medium': 'Medium',
  'set.large': 'Large',
  'set.behaviour': 'Behaviour',
  'set.motion': 'Motion',
  'set.motionHint': 'Animations and transitions',
  'set.on': 'On',
  'set.reduced': 'Reduced',
  'set.sendWith': 'Send messages with',
  'set.wrap': 'Wrap long lines',
  'set.wrapHint': 'In terminal output',

  // Account
  'acct.plan': 'Plan',
  'acct.planLocked': 'CN Security needs a paid CyberNeurova plan.',
  'acct.planPaid': 'Includes CN Security and one target slot.',
  'acct.planCompany': 'Your company pays for its slots. Models run on your own CyberNeurova plan.',
  'acct.upgrade': 'Upgrade',
  'acct.changePlan': 'Change plan',
  'acct.type': 'Account type',
  'acct.individual': 'Individual',
  'acct.company': 'Company',
  'acct.signedInWith': 'Signed in with',
  'acct.signedInWithHint': 'Your CyberNeurova account. Change your name, email or password there.',
  'acct.openCN': 'Open CyberNeurova',
  'acct.logout': 'Log out',
  'acct.logoutHint': 'Sign out of CN Security on this device.',
  'acct.signIn': 'Sign in with CyberNeurova',

  // Billing
  'bill.cnPlan': 'CyberNeurova plan',
  'bill.cnPlanLocked': 'CN Security is included with paid plans. Model use comes from your plan.',
  'bill.cnPlanPaid': 'Includes CN Security, model use and one target slot.',
  'bill.manage': 'Manage',
  'bill.slots': 'Extra target slots',
  'bill.vpsNote': 'Slots pay for the server your runs use: the sandbox (VPS) and its IP address. They don\'t include model use. Models come from your CyberNeurova plan: buy or upgrade it on CyberNeurova.',
  'bill.buyModels': 'Get a CyberNeurova plan',
  'bill.slotsHint': 'Test more than one target at a time. Slots stack: buy as many as you need, billed monthly in USD.',
  'bill.shared': 'Shared IP',
  'bill.sharedHint': 'Runs from a shared IP address.',
  'bill.private': 'Private IP',
  'bill.privateHint': 'Its own sandbox and private IP address.',
  'bill.perMonth': '/month',
  'bill.add': 'Add a slot',
  'bill.opening': 'Opening checkout…',
  'bill.payCard': 'Pay by card',
  'bill.payCrypto': 'Pay with crypto',
  'bill.cryptoHint': 'Crypto slots don’t renew by themselves: near the end of each month this page shows “Pay renewal”. Pay within a few days to keep the slot.',
  'bill.payNow': 'Pay renewal',
  'bill.renewalDue': 'Renewal due',
  'bill.crypto': 'Crypto',
  'bill.none': 'No extra slots yet.',
  'bill.yourSlots': 'Your extra slots',
  'bill.renews': 'Renews {date}',
  'bill.ends': 'Ends {date}',
  'bill.cancel': 'Cancel',
  'bill.cancelConfirm': 'Stop renewing? The slot lasts until the end of the month you paid for.',
  'bill.keep': 'Keep it',
  'bill.stop': 'Stop renewing',
  'bill.status.pending': 'Waiting for payment',
  'bill.status.active': 'Active',
  'bill.status.past_due': 'Payment failed',
  'bill.status.cancelled': 'Cancelled',
  'bill.status.expired': 'Ended',
  'bill.ownerOnly': "Only your company's owner or an admin can buy slots.",
  'bill.notOpen': "Buying slots isn't open yet. Email support@cyberneurova.com to add one.",
  'bill.paid': 'Payment received. Your new slot shows here once the payment service confirms it, usually within a minute.',

  // Targets
  'tg.eyebrow': 'Targets',
  'tg.title': 'Your targets',
  'tg.lede': "Each slot holds one target you're authorized to test: a domain or an IP address. Runs only reach the targets in your slots, and their subdomains. Delete a target to set another.",
  'tg.ledeLocal': "Targets your projects have tested on this computer. Each project's scope decides what a run may reach.",
  'tg.emptyLocal': 'No targets tested yet.',
  'tg.emptyLocalHint': 'Start a session in a project: every host it tests shows up here, with its scans.',
  'tg.loading': 'Loading your targets',
  'tg.inUse': '{used} of {allowed} slots in use',
  'tg.inUseOne': '{used} of 1 slot in use',
  'tg.included': 'Your plan includes one slot.',
  'tg.includedPlus': 'One slot from your plan, plus {n} paid.',
  'tg.companyShared': "Shared by everyone in {company}.",
  'tg.added': 'Added {date}',
  'tg.delete': 'Delete',
  'tg.deleting': 'Deleting…',
  'tg.deleteConfirm': 'Delete this target?',
  'tg.keep': 'Keep',
  'tg.target': 'Target',
  'tg.targetPh': 'example.com or 203.0.113.7',
  'tg.note': 'Note',
  'tg.optional': '(optional)',
  'tg.notePh': 'e.g. Example Corp bug bounty program',
  'tg.rules': 'Only add a target you own or have written permission to test, such as a bug bounty program’s scope. Hospitals, schools and government sites are refused.',
  'tg.add': 'Add target',
  'tg.adding': 'Adding…',
  'tg.full': 'All your slots are in use.',
  'tg.fullHint': 'Delete a target above to set another, or add a slot to test more than one at a time.',
  'tg.memberOnly': "Your company's owner or an admin sets the targets. You can run against any of them.",
  'tg.noSlots': 'No slots on the Free plan.',
  'tg.noSlotsHint': 'Every paid CyberNeurova plan includes one target slot.',

  // Onboarding
  'ob.title': 'How will you use CN Security?',
  'ob.lede': 'Choose the account that fits. You can change it later in Settings.',
  'ob.individual': 'Individual',
  'ob.individualHint': 'For yourself: bug bounties, your own apps and research. One slot is included with your paid plan.',
  'ob.company': 'Company',
  'ob.companyHint': 'For a team: buy slots for your company and add your people. Everyone works on the same targets.',
  'ob.continue': 'Continue',
  'ob.back': 'Back',
  'ob.companyTitle': 'About your company',
  'ob.companyLede': 'This helps us set up the right number of slots and support.',
  'ob.name': 'Company name',
  'ob.website': 'Website',
  'ob.country': 'Country',
  'ob.industry': 'Industry',
  'ob.industryPh': 'e.g. Fintech, e-commerce, healthcare',
  'ob.workers': 'How many people work there?',
  'ob.slots': 'How many slots do you need?',
  'ob.slotsHint': 'One target per slot. You can buy more any time.',
  'ob.role': 'Your role',
  'ob.rolePh': 'e.g. Head of security',
  'ob.details': 'What will you test?',
  'ob.detailsPh': 'Your apps, APIs, networks or programs, and anything we should know.',
  'ob.create': 'Create company account',
  'ob.creating': 'Saving…',
  'ob.invites': 'You have an invite',
  'ob.inviteFrom': '{who} invited you to join {company}.',
  'ob.inviteNoWho': 'You were invited to join {company}.',
  'ob.join': 'Join',
  'ob.decline': 'Decline',
  'ob.choose': 'Choose',

  // Team
  'team.title': 'Team',
  'team.company': 'Company',
  'team.details': 'Company details',
  'team.save': 'Save',
  'team.saved': 'Saved',
  'team.people': 'People',
  'team.you': 'You',
  'team.owner': 'Owner',
  'team.admin': 'Admin',
  'team.member': 'Member',
  'team.remove': 'Remove',
  'team.leave': 'Leave company',
  'team.invite': 'Invite someone',
  'team.inviteHint': 'They sign in with this email at cnsecurity.cyberneurova.ai and accept the invite. Models run on their own CyberNeurova plan.',
  'team.email': 'Email address',
  'team.send': 'Invite',
  'team.pending': 'Waiting to join',
  'team.cancelInvite': 'Cancel invite',
  'team.personal': 'This is a personal account.',
  'team.personalHint': 'Turn it into a company account to buy slots for your company and add your people. Your targets come with you.',
  'team.makeCompany': 'Set up a company',
  'team.emailed': 'Invite emailed to {email}.',
  'team.notEmailed': "Invite saved, but the email didn't go out ({why}). Ask them to sign in at cnsecurity.cyberneurova.ai.",
  'team.resend': 'Resend',
  'team.memberNote': 'Only the owner or an admin can change the company and its people.',

  // Language suggestion
  'lang.suggest': 'CN Security is available in {language}.',
  'lang.switch': 'Switch',
  'lang.keep': 'Keep English',
  'up.eyebrow': 'Upgrade to use CN Security',
  'up.title': 'CN Security comes with paid CyberNeurova plans',
  'up.lede': 'You\'re on the {plan}. Upgrade your CyberNeurova plan to set a target, run tests and see findings. Your plan also covers the models CN Security uses.',
  'up.cta': 'See CyberNeurova plans',
  'up.learn': 'Learn about CN Security',
  'up.f1': 'One target slot included',
  'up.f1b': 'Set the domain or IP you are authorized to test, such as a bug bounty scope. Add more slots any time.',
  'up.f2': 'An agent that tests safely',
  'up.f2b': 'It plans, runs tools in an isolated sandbox, checks each finding and asks before anything risky.',
  'up.f3': 'Findings with proof',
  'up.f3b': 'Every finding comes with the recorded requests that prove it, how severe it is and how to fix it.',
  'up.f4': 'Bug bounty programs built in',
  'up.f4b': 'Browse public programs and start a session with their scope already filled in.',
  'up.after': 'Already upgraded?',
  'up.refresh': 'Sign in again to refresh your plan',
  'up.keyTitle': "Have a CyberNeurova API key?",
  'up.keyBody': "A CyberNeurova API key with credit also opens CN Security, on any plan. Runs are paid from the key's credit.",
  'up.keyCta': "Add your API key",
  'up.keyEmpty': "Your CyberNeurova API key has no credit left. Top it up on OpenRoute to keep using CN Security.",
  'projects.planDefault': "{name} on your CyberNeurova plan · {size} context",
  'projects.keyDefault': "Runs on your CyberNeurova API key's credit",
  'lang.detected': 'Showing CN Security in {language}, the language of your browser.',
  'lang.useEnglish': 'Use English',
  'lang.ok': 'Keep it',

  // Signed out
  'in.title': 'Sign in to CN Security',
  'in.lede': 'Use your CyberNeurova account to continue.',
  'out.title': "You're signed out",
  'out.lede': 'Sign in with your CyberNeurova account to use CN Security again.',

  // Common
  'common.loading': 'Loading',
  'common.error': 'Something went wrong. Try again.',
  'notice.maintenance': 'CN Security is being updated. Running scans are paused and carry on by themselves in a few minutes.',
};

const en = { ...base, ...projects, ...session, ...session2, ...findings, ...settings, ...steps, ...helper, ...chat, ...methods, ...stage, ...diagram, ...shots, ...lens, ...graphpick, ...report, ...review, ...files, ...folders, ...report2, ...navsec, ...patches, ...tree, ...tree2, ...menu2, ...menu3, ...menu4, ...shell, ...dash, ...proj, ...triage, ...pathPart, ...chainPart, ...scanPart, ...subsPart, ...askPart, ...updates, ...localmodels };

export type Dict = Record<keyof typeof en, string>;
export default en as Dict;
