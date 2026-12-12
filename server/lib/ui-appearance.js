'use strict';

const DEFAULT = Object.freeze({ theme: '', accent: '', logo: '' });
const KEY = 'ui_appearance';

function validateAppearance(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  if (Object.keys(value).some((key) => !Object.hasOwn(DEFAULT, key))) return null;
  const { theme = '', accent = '', logo = '' } = value;
  if (!['', 'Dark', 'Light'].includes(theme)) return null;
  if (typeof accent !== 'string' || (accent !== '' && !/^#[0-9a-f]{6}$/i.test(accent))) return null;
  if (typeof logo !== 'string' || (logo !== '' && !/^[1-9][0-9]{0,19}$/.test(logo))) return null;
  return { theme, accent: accent.toUpperCase(), logo };
}

function readAppearance(raw) {
  try { return validateAppearance(JSON.parse(raw[KEY])) || DEFAULT; }
  catch { return DEFAULT; }
}

function renderAppearance(appearance) {
  const { theme, accent, logo } = validateAppearance(appearance) || DEFAULT;
  const rgb = accent ? accent.slice(1).match(/../g).map((hex) => parseInt(hex, 16)).join(', ') : '';
  return [
    theme && `Theme = "${theme}"`,
    rgb && `Accent = Color3.fromRGB(${rgb})`,
    logo && `Logo = "rbxassetid://${logo}"`,
  ].filter(Boolean).join(', ');
}

module.exports = { KEY, validateAppearance, readAppearance, renderAppearance };
