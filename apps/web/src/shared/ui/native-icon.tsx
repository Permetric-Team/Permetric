import type { SVGProps } from 'react';

const paths = {
  message: 'M5 4h14a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H9l-6 4V6a2 2 0 0 1 2-2Z M7 9h10 M7 13h7',
  close: 'm6 6 12 12 M18 6 6 18',
  plus: 'M12 5v14 M5 12h14',
  up: 'M12 19V5 m-6 6 6-6 6 6',
  right: 'm9 5 7 7-7 7',
  download: 'M12 3v12 m-5-5 5 5 5-5 M4 16v4h16v-4',
  info: 'M12 11v6 M12 7h.01 M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z',
  fit: 'M9 3H3v6 M15 3h6v6 M21 15v6h-6 M9 21H3v-6',
  minus: 'M5 12h14',
  shield: 'M12 3 3 6v6c0 5 9 9 9 9s9-4 9-9V6l-9-3Z m-4 9 3 3 5-6',
} as const;

export function NativeIcon({ name, ...props }: SVGProps<SVGSVGElement> & { name: keyof typeof paths }) {
  return <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" {...props}><path d={paths[name]} /></svg>;
}
