// Is this post a crypto-drop pitch: "Free ETH Drop is LIVE … Scan wallet:
// https://…"? (Adam, 2026-12-23: they keep coming, each from a new account.)
// The account, the wording and the link's code change every time, so neither
// a mute nor counting copies stops them; what stays is the shape: a link, a
// coin, and an offer to claim something or to check a wallet. Measured on
// 9,000 posts of that day: all 467 of two campaigns, nobody with more than
// one follower. Callers let people the reader follows through.
// nwcpush in coinosv3-server keeps a copy, for the phone's alerts.
const MEDIA = /https?:\/\/\S+\.(?:jpe?g|png|gif|webp|avif|mp4|mov|webm|m3u8|mp3)(?:\?\S*)?(?=\s|$)/gi;
const LINK = /https?:\/\/\S+|\b[a-z0-9-]+\.(?:cc|xyz|top|app|tech|io|site|live|click|vip|fun|claims?)\/\S*/i;
const COIN = /\b(?:eth|ethereum|crypto|tokens?|wallets?|sol|solana|usdt|usdc|bnb|arb|arbitrum|btc|bitcoin|sats|xrp|doge|nfts?|on-?chain|web3|defi|memecoins?)\b|\$[a-z]{2,6}\b/i;
// an offer that says it all…
const PITCH = [
  /\bfree (?:eth|btc|bitcoin|sol|bnb|usdt|usdc|xrp|crypto|tokens?|nfts?|airdrops?)\b/i,
  /\b(?:eth|btc|sol|bnb|token|crypto|usdt|xrp) (?:air)?(?:drop|giveaway|bonus|reward alert)\b/i,
  /\b(?:scan|verify|connect|check|validate|sync|link)(?: if)?(?: your| my)? (?:crypto |eth(?:ereum)? )?wallets?\b/i,
  /\bwallet (?:snapshot|check(?:er)?|scan(?:ner)?|qualif\w+|eligib\w+)\b/i,
  /\b(?:eligib\w+|air-?drop|snapshot|claim) (?:check(?:er)?|window)\b/i,
];
// …and words that only do together
const HINT = [
  /\bair-?drops?\b/i, /\bgive-?aways?\b/i, /\bclaim(?:ing)?\b/i, /\beligib\w+/i, /\ballocations?\b/i,
  /\bsnapshot\b/i, /\breward(?:s| pool)?\b/i, /\bbonus\b/i, /\bno (?:gas|signature)\b/i, /\bparticipate\b/i, /\bchecker\b/i,
];
export function isScamText(content) {
  const s = String(content || '');
  if (s.length > 700) return false; // these are short; an article about airdrops is not one
  const said = s.replace(MEDIA, ' ');
  if (!LINK.test(said)) return false;
  const words = said.replace(/https?:\/\/\S+/gi, ' ');
  if (!COIN.test(words)) return false;
  const hints = HINT.reduce((n, re) => n + re.test(words), 0);
  const pitches = PITCH.reduce((n, re) => n + re.test(words), 0);
  return hints >= 3 || pitches >= 2 || (pitches === 1 && hints >= 1);
}
