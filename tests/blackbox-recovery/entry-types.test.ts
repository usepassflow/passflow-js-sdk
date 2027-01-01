import { expectTypeOf, test } from 'vitest';
import type { Passflow } from '../../lib';

test('requires exactly one identifier in the types of both recovery entry routes', () => {
  type Recovery = Passflow['recovery'];
  type Start = Parameters<Recovery['start']>[0];
  type RequestAdmin = Parameters<Recovery['requestAdmin']>[0];
  type Valid = { email: string } | { phone: string } | { username: string };
  type Invalid =
    | Record<string, never>
    | { email: string; phone: string }
    | { email: string; username: string }
    | { phone: string; username: string }
    | { email: string; phone: string; username: string };

  expectTypeOf<Valid>().toExtend<Start>();
  expectTypeOf<Valid>().toExtend<RequestAdmin>();
  expectTypeOf<Extract<Invalid, Start>>().toBeNever();
  expectTypeOf<Extract<Invalid, RequestAdmin>>().toBeNever();
});
