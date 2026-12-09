import { mount } from 'svelte';
import './styles.css';
import App from './App.svelte';
import { applyBrand, applyTheme, initialBrand, initialTheme } from './lib/theme';
import { locale, setLocale } from './lib/i18n';

applyTheme(initialTheme());
applyBrand(initialBrand());
setLocale(locale());

const target = document.getElementById('app');
if (!target) throw new Error('missing #app');
export default mount(App, { target });
