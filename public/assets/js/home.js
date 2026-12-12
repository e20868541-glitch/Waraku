'use strict';

const button = document.querySelector('button');
const address = document.querySelector('#address');
const statusLine = document.querySelector('[role="status"]');
const ru = (localStorageLanguage() || navigator.language).startsWith('ru');
function localStorageLanguage() {
  try { return localStorage.getItem('wk_lang'); } catch { return null; }
}
document.documentElement.lang = ru ? 'ru' : 'en';
button.setAttribute('aria-label', ru ? 'Копировать ссылку' : 'Copy link');
button.hidden = false;
let timer;
button.addEventListener('click', async () => {
  clearTimeout(timer);
  let copied = false;
  try {
    await navigator.clipboard.writeText(address.textContent);
    copied = true;
  } catch {
    const selection = window.getSelection();
    selection.selectAllChildren(address);
    try { copied = document.execCommand('copy'); } catch {}
    if (copied) selection.removeAllRanges();
  }
  button.classList.toggle('done', copied);
  statusLine.textContent = copied ? (ru ? 'Скопировано' : 'Copied') : (ru ? 'Ссылка выделена' : 'Link selected');
  timer = setTimeout(() => {
    button.classList.remove('done');
    statusLine.textContent = '';
  }, 1600);
});
