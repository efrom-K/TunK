import type { Profile } from './client'

const aliases: Record<string, string> = {
  japan: 'jp',
  япония: 'jp',
  токио: 'jp',
  tokyo: 'jp',
  netherlands: 'nl',
  holland: 'nl',
  нидерланды: 'nl',
  нидерланд: 'nl',
  амстердам: 'nl',
  amsterdam: 'nl',
  germany: 'de',
  германия: 'de',
  франкфурт: 'de',
  frankfurt: 'de',
  finland: 'fi',
  финляндия: 'fi',
  хельсинки: 'fi',
  helsinki: 'fi',
  'united states': 'us',
  usa: 'us',
  америка: 'us',
  сша: 'us',
  'new york': 'us',
  'нью-йорк': 'us',
  singapore: 'sg',
  сингапур: 'sg',
  'united kingdom': 'gb',
  'great britain': 'gb',
  britain: 'gb',
  великобритания: 'gb',
  лондон: 'gb',
  london: 'gb',
  france: 'fr',
  франция: 'fr',
  париж: 'fr',
  paris: 'fr',
  jp: 'jp',
  nl: 'nl',
  de: 'de',
  fi: 'fi',
  us: 'us',
  sg: 'sg',
  gb: 'gb',
  uk: 'gb',
  fr: 'fr',
}

// Compile once. A numeric server suffix is common in names such as NL1 and DE-02.
const entries = Object.entries(aliases)
  .sort(([a], [b]) => b.length - a.length)
  .map(
    ([word, code]) =>
      [new RegExp(`(?:^|[^\\p{L}\\p{N}])${word}(?=\\d*(?:$|[^\\p{L}\\p{N}]))`, 'iu'), code] as const,
  )

function fromWords(value?: string) {
  if (!value) return ''
  const normalized = value.replace(/[‐‑–—_]/g, '-').replace(/new-york/gi, 'new york')
  return entries.find(([pattern]) => pattern.test(normalized))?.[1] ?? ''
}

export function countryCode(profile: Pick<Profile, 'name' | 'flag' | 'country' | 'city'>): string {
  const hint = profile.flag?.trim().toLowerCase()
  if (hint && /^(?:[a-z]{2}|usa)$/.test(hint)) return aliases[hint] ?? hint
  const flag = (profile.flag || profile.name).match(/\p{Regional_Indicator}{2}/u)?.[0]
  if (flag) return [...flag].map((c) => String.fromCharCode(c.codePointAt(0)! - 0x1f1e6 + 97)).join('')
  return (
    fromWords(profile.flag) ||
    fromWords(profile.country) ||
    fromWords(profile.city) ||
    fromWords(profile.name)
  )
}
