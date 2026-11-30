/**
 * Vitest 전역 설정.
 *
 * 현재 테스트는 vitest 기본 매처(toBeTruthy/toBeNull 등)만 사용하므로
 * jest-dom 매처는 등록하지 않는다. 필요해지면 아래 한 줄을 추가한다.
 *   import '@testing-library/jest-dom/vitest';
 */
import { cleanup } from '@testing-library/react';
import { afterEach } from 'vitest';

afterEach(() => {
  cleanup();
});
