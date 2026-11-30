import 'reflect-metadata';
import { ExecutionContext, NotFoundException } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { GUARDS_METADATA } from '@nestjs/common/constants';
import { AnalysisAccessGuard } from './analysis-access.guard';
import { AnalysesController } from './analyses.controller';
import { AnalysesService } from './analyses.service';
import { SessionGuard } from '../auth/session.guard';

const methods = [
  'get', 'stream', 'listFindings', 'evidence', 'unused', 'graph',
  'chokepoints', 'manifest', 'ismsPReport', 'chat', 'chatStream', 'cancel', 'triage',
] as const;

describe('analysis authorization', () => {
  // Use the real ownership check and real controller metadata without spawning
  // analyzers, calling GitHub or opening the application's persistent database.
  const service = Object.create(AnalysesService.prototype) as AnalysesService;
  (service as unknown as { store: Map<string, unknown> }).store = new Map([
    ['owned', { userId: 'alice' }], ['foreign', { userId: 'bob' }],
  ]);
  const guard = new AnalysisAccessGuard(service, new Reflector());
  const context = (method: keyof AnalysesController, id: string | undefined, role = 'REVIEWER') => ({
    getHandler: () => AnalysesController.prototype[method],
    getClass: () => AnalysesController,
    switchToHttp: () => ({ getRequest: () => ({ params: { id }, session: { userId: 'alice', role } }) }),
  }) as unknown as ExecutionContext;

  it('protects every analysis endpoint before its handler runs', () => {
    expect(Reflect.getMetadata(GUARDS_METADATA, AnalysesController)).toEqual([
      SessionGuard, AnalysisAccessGuard,
    ]);
  });

  it.each(methods)('%s rejects a foreign analysis including stream and mutation paths', (method) => {
    expect(() => guard.canActivate(context(method, 'foreign'))).toThrow(NotFoundException);
  });

  it.each(methods)('%s accepts its owner with a reviewer role', (method) => {
    expect(guard.canActivate(context(method, 'owned'))).toBe(true);
  });

  it.each(['create', 'triage', 'cancel'] as const)('VIEWER cannot %s', (method) => {
    expect(() => guard.canActivate(context(method, method === 'create' ? undefined : 'owned', 'VIEWER')))
      .toThrow(/Forbidden/);
  });

  it('VIEWER can read its own result', () => {
    expect(guard.canActivate(context('get', 'owned', 'VIEWER'))).toBe(true);
  });

  it('ADMIN cannot read another user private result', () => {
    expect(() => guard.canActivate(context('get', 'foreign', 'ADMIN'))).toThrow(NotFoundException);
  });

  it('unknown IDs are also 404', () => {
    expect(() => guard.canActivate(context('get', 'missing'))).toThrow(NotFoundException);
  });

  it('dev injection requires ADMIN', () => {
    expect(() => guard.canActivate(context('devInject', undefined))).toThrow(/Forbidden/);
    expect(guard.canActivate(context('devInject', undefined, 'ADMIN'))).toBe(true);
  });

  it('withdrawal cancels running jobs, closes streams and removes only user data', () => {
    const instance = Object.create(AnalysesService.prototype) as AnalysesService;
    const own = { id: 'a', userId: 'alice', canceled: false, proc: { kill: jest.fn() }, events$: { complete: jest.fn() } };
    const other = { userId: 'bob' };
    const store = new Map<string, unknown>([['a', own], ['b', other]]);
    const cache = new Map([['a', {}], ['b', {}]]);
    const persist = { deleteByUser: jest.fn(), upsert: jest.fn() };
    Object.assign(instance, { store, chatAnalysisCache: cache, persistStore: persist });
    expect(instance.purgeUser('alice')).toBe(1);
    expect(own.canceled).toBe(true);
    expect(own.proc.kill).toHaveBeenCalledWith('SIGTERM');
    expect(own.events$.complete).toHaveBeenCalled();
    expect([...store.keys()]).toEqual(['b']);
    expect([...cache.keys()]).toEqual(['b']);
    expect(persist.deleteByUser).toHaveBeenCalledWith('alice');
    (instance as unknown as { persist(rec: unknown): void }).persist(own);
    expect(persist.upsert).not.toHaveBeenCalled();
  });
});
