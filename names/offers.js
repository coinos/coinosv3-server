// Who a custom BOLT 12 offer belongs to. An offer belongs to the key that
// held the name when it was made, not to the name: names are released and
// taken by someone else (reported by BlockCraft Security Team, 2027-01-02).

export const offerIsOf = (offer, owner, name) => (offer.pubkey ? offer.pubkey === owner : offer.key === name);

// The name a new or listed offer goes under, for the key that signed.
// `wanted` is the name the app says it is for. Without it, a name of the
// signer's own comes first: anyone can write any key as their name's manager,
// so being listed there proves nothing about which name the signer means.
export function offerName(names, signer, wanted) {
  if (wanted) {
    const rec = Object.hasOwn(names, wanted) ? names[wanted] : null;
    return rec && (rec.pubkey === signer || rec.manager === signer) ? { name: wanted } : { error: 'not your name', status: 403 };
  }
  const own = Object.keys(names).find((n) => names[n].pubkey === signer);
  if (own) return { name: own };
  const run = Object.keys(names).filter((n) => names[n].manager === signer);
  if (!run.length) return { error: 'claim a name first', status: 400 };
  if (new Set(run.map((n) => names[n].pubkey)).size > 1) return { error: 'say which name this is for', status: 409 };
  return { name: run[0] };
}

// The name to pay for an offer's payment: the one it was made under while the
// same key holds it, else a name that key holds now. When there is none, the
// old name comes back and delivery, which checks the key, parks the money.
export function offerPayee(names, offer) {
  if (!offer.pubkey || names[offer.key]?.pubkey === offer.pubkey) return offer.key;
  const held = Object.keys(names).filter((n) => names[n].pubkey === offer.pubkey);
  return held.find((n) => n.endsWith('@' + offer.key.split('@')[1])) || held[0] || offer.key;
}
