// Supabase Edge Function "admin-users": створення учнів, скидання пароля, блокування, видалення.
// Працює лише для адміністратора. Ключ service_role не потрапляє в браузер.
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.45.4'

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
}
const json = (b: unknown, s = 200) =>
  new Response(JSON.stringify(b), { status: s, headers: { ...cors, 'Content-Type': 'application/json' } })
const DOMAIN = '@3dspace.app'

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: cors })
  const sb = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!)
  const jwt = (req.headers.get('Authorization') || '').replace('Bearer ', '')
  const { data: u } = await sb.auth.getUser(jwt)
  const { data: me } = await sb.from('profiles').select('role,status').eq('id', u?.user?.id ?? '').maybeSingle()
  if (!me || me.role !== 'admin' || me.status !== 'active') return json({ error: 'Лише для адміністратора' }, 403)

  const b = await req.json()
  try {
    if (b.action === 'create') {
      const login = String(b.login || '').trim().toLowerCase()
      if (!/^[a-z0-9._-]{3,30}$/.test(login)) return json({ error: 'Логін: 3–30 символів a-z, 0-9, . _ -' }, 400)
      if (String(b.password || '').length < 6) return json({ error: 'Пароль щонайменше 6 символів' }, 400)
      const { data, error } = await sb.auth.admin.createUser({ email: login + DOMAIN, password: b.password, email_confirm: true })
      if (error) return json({ error: error.message }, 400)
      const { error: e2 } = await sb.from('profiles').upsert({ id: data.user.id, login, full_name: b.full_name || login, role: 'student', status: 'active' })
      if (e2) { await sb.auth.admin.deleteUser(data.user.id); return json({ error: e2.message }, 400) }
      return json({ id: data.user.id })
    }
    if (b.action === 'reset') {
      if (String(b.password || '').length < 6) return json({ error: 'Пароль щонайменше 6 символів' }, 400)
      const { error } = await sb.auth.admin.updateUserById(b.id, { password: b.password })
      return error ? json({ error: error.message }, 400) : json({ ok: true })
    }
    if (b.action === 'status') {
      await sb.from('profiles').update({ status: b.status }).eq('id', b.id)
      await sb.auth.admin.updateUserById(b.id, { ban_duration: b.status === 'blocked' ? '876000h' : 'none' })
      return json({ ok: true })
    }
    if (b.action === 'delete') {
      const { error } = await sb.auth.admin.deleteUser(b.id)
      return error ? json({ error: error.message }, 400) : json({ ok: true })
    }
    return json({ error: 'Невідома дія' }, 400)
  } catch (e) {
    return json({ error: String(e) }, 500)
  }
})
