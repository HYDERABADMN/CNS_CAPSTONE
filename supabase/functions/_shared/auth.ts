import { createClient, SupabaseClient, User } from 'https://esm.sh/@supabase/supabase-js@2.49.1';

export interface AuthContext {
  user: User;
  role: 'admin' | 'employee';
  supabaseAdmin: SupabaseClient;
  supabaseUser: SupabaseClient;
}

export function getServiceClient(): SupabaseClient {
  const url = Deno.env.get('SUPABASE_URL') ?? '';
  const serviceKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '';
  return createClient(url, serviceKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
}

export async function requireAuthenticatedUser(req: Request): Promise<AuthContext> {
  const authHeader = req.headers.get('Authorization');
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    throw new HttpError(401, 'Missing or malformed Authorization Bearer token');
  }

  const url = Deno.env.get('SUPABASE_URL') ?? '';
  const anonKey = Deno.env.get('SUPABASE_ANON_KEY') ?? '';

  const supabaseUser = createClient(url, anonKey, {
    global: { headers: { Authorization: authHeader } },
    auth: { persistSession: false, autoRefreshToken: false },
  });

  const { data: userData, error } = await supabaseUser.auth.getUser();
  if (error || !userData?.user) {
    throw new HttpError(401, 'Session invalid, expired, or revoked');
  }

  const supabaseAdmin = getServiceClient();
  const { data: roleRow } = await supabaseAdmin
    .from('user_roles')
    .select('role')
    .eq('user_id', userData.user.id)
    .single();

  const { data: profileRow } = await supabaseAdmin
    .from('profiles')
    .select('account_status')
    .eq('id', userData.user.id)
    .single();

  if (profileRow?.account_status && profileRow.account_status !== 'active') {
    throw new HttpError(403, `Account is ${profileRow.account_status}`);
  }

  return {
    user: userData.user,
    role: roleRow?.role === 'admin' ? 'admin' : 'employee',
    supabaseAdmin,
    supabaseUser,
  };
}

export async function requireAdmin(req: Request): Promise<AuthContext> {
  const ctx = await requireAuthenticatedUser(req);
  if (ctx.role !== 'admin') {
    throw new HttpError(403, 'Administrator privileges required');
  }
  return ctx;
}

export class HttpError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export function maskIpAddress(req: Request): string {
  const forwarded = req.headers.get('x-forwarded-for') ?? req.headers.get('cf-connecting-ip') ?? '127.0.0.1';
  const ip = forwarded.split(',')[0].trim();
  const parts = ip.split('.');
  if (parts.length === 4) {
    return `${parts[0]}.${parts[1]}.${parts[2]}.x`;
  }
  return 'masked-ipv6';
}
