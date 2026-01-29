import EditOutlinedIcon from '@mui/icons-material/EditOutlined'
import SearchIcon from '@mui/icons-material/Search'
import {
  Box,
  Button,
  Checkbox,
  Chip,
  IconButton,
  InputAdornment,
  MenuItem,
  Paper,
  Stack,
  Snackbar,
  TextField,
  Typography,
} from '@mui/material'
import Alert from '@mui/material/Alert'
import { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { apiFetch, useApiToken } from '../api/client'
import { useWorkspace } from '../hooks/useWorkspace'
import { useWorkspaceEvents } from '../hooks/useWorkspaceEvents'
import { getWorkspacePermissions } from '../utils/permissions'
import { addDays, dateFromYmdLocal, startOfWeekMonday, startOfWeekSunday, yyyyMmDdLocal } from '../utils/date'
import { useSettings } from '../app/settings'

type ServerPlanningItem = {
  id: string
  userId?: string
  date: string
  start: string
  end: string
  title: string
  notes?: string | null
  priority: 'low' | 'medium' | 'high'
  status: 'todo' | 'in_progress' | 'done'
  tagsJson?: string
}

export function TasksOverviewPage() {
  const navigate = useNavigate()
  const token = useApiToken()
  const { currentWorkspace } = useWorkspace()
  const { weekStart } = useSettings()
  const permissions = getWorkspacePermissions(currentWorkspace?.role)
  const canEdit = permissions.canEdit
  const [q, setQ] = useState('')
  const [priority, setPriority] = useState<'all' | ServerPlanningItem['priority']>('all')
  const [status, setStatus] = useState<'all' | ServerPlanningItem['status']>('all')
  const [dateFilter, setDateFilter] = useState<'all' | 'today' | 'week' | 'month'>('all')
  const [selectedMonth, setSelectedMonth] = useState(() => {
    const now = new Date()
    return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`
  })
  const [items, setItems] = useState<ServerPlanningItem[]>([])
  const [refreshTick, setRefreshTick] = useState(0)
  const [selectedIds, setSelectedIds] = useState<string[]>([])
  const [lastSelectedId, setLastSelectedId] = useState<string | null>(null)
  const [bulkStatus, setBulkStatus] = useState<ServerPlanningItem['status'] | ''>('')
  const [bulkPriority, setBulkPriority] = useState<ServerPlanningItem['priority'] | ''>('')
  const [bulkLoading, setBulkLoading] = useState(false)
  const [bulkToast, setBulkToast] = useState<{ message: string; severity: 'success' | 'error' } | null>(null)

  const now = new Date()
  const today = yyyyMmDdLocal(now)
  const todayDate = dateFromYmdLocal(today)
  const todayLabel = todayDate.toLocaleDateString('nl-NL', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' })
  
  const weekStartDate = weekStart === 'sunday' ? startOfWeekSunday(now) : startOfWeekMonday(now)
  const weekStartYmd = yyyyMmDdLocal(weekStartDate)
  const weekEndYmd = yyyyMmDdLocal(addDays(weekStartDate, 6))

  useWorkspaceEvents((evt) => {
    if (evt.type === 'planning') setRefreshTick((v) => v + 1)
  })

  useEffect(() => {
    if (!token || !currentWorkspace?.id) return
    const workspaceId = String(currentWorkspace.id)
    const url = `/planning?workspaceId=${encodeURIComponent(workspaceId)}`
    let cancelled = false
    async function sync() {
      try {
        const result = await apiFetch(url, { token: token || undefined })
        if (cancelled) return
        const remoteItems = (result.items || []) as ServerPlanningItem[]
        setItems(remoteItems)
      } catch {
        // ignore (offline etc)
      }
    }
    void sync()
    const interval = setInterval(() => {
      if (!cancelled) void sync()
    }, 30000)
    return () => {
      cancelled = true
      clearInterval(interval)
    }
  }, [token, currentWorkspace?.id, refreshTick])

  const itemsSorted = useMemo(() => {
    const list = items.slice()
    list.sort((a, b) => (a.date + a.start).localeCompare(b.date + b.start))
    return list
  }, [items])

  const filtered = useMemo(() => {
    const qq = q.trim().toLowerCase()
    return itemsSorted.filter((it) => {
      if (priority !== 'all' && it.priority !== priority) return false
      if (status !== 'all' && it.status !== status) return false
      
      // Date filter
      if (dateFilter === 'today' && it.date !== today) return false
      if (dateFilter === 'week' && (it.date < weekStartYmd || it.date > weekEndYmd)) return false
      if (dateFilter === 'month') {
        const itemMonth = it.date.slice(0, 7) // YYYY-MM
        if (itemMonth !== selectedMonth) return false
      }
      
      if (!qq) return true
      
      // Enhanced search: also search in month names
      const itemDate = dateFromYmdLocal(it.date)
      const monthName = itemDate.toLocaleDateString('nl-NL', { month: 'long' })
      const monthNameShort = itemDate.toLocaleDateString('nl-NL', { month: 'short' })
      const hay = `${it.title} ${it.notes ?? ''} ${it.date} ${it.start}-${it.end} ${monthName} ${monthNameShort}`.toLowerCase()
      return hay.includes(qq)
    })
  }, [itemsSorted, q, priority, status, dateFilter, today, weekStartYmd, weekEndYmd, selectedMonth])

  const grouped = useMemo(() => {
    const map = new Map<string, ServerPlanningItem[]>()
    for (const it of filtered) {
      const arr = map.get(it.date) ?? []
      arr.push(it)
      map.set(it.date, arr)
    }
    return Array.from(map.entries())
  }, [filtered])

  function toggleSelection(id: string, checked: boolean, shiftKey: boolean) {
    const orderedIds = filtered.map((it) => it.id)
    const next = new Set(selectedIds)
    if (shiftKey && lastSelectedId) {
      const start = orderedIds.indexOf(lastSelectedId)
      const end = orderedIds.indexOf(id)
      if (start >= 0 && end >= 0) {
        const [from, to] = start < end ? [start, end] : [end, start]
        for (const itemId of orderedIds.slice(from, to + 1)) {
          if (checked) next.add(itemId)
          else next.delete(itemId)
        }
      } else if (checked) {
        next.add(id)
      } else {
        next.delete(id)
      }
    } else if (checked) {
      next.add(id)
    } else {
      next.delete(id)
    }
    setSelectedIds(Array.from(next))
    setLastSelectedId(id)
  }

  async function applyBulkUpdate() {
    if (!canEdit) return
    if (!token || !currentWorkspace?.id) return
    const updates: { status?: ServerPlanningItem['status']; priority?: ServerPlanningItem['priority'] } = {}
    if (bulkStatus) updates.status = bulkStatus
    if (bulkPriority) updates.priority = bulkPriority

    if (Object.keys(updates).length === 0) {
      setBulkToast({ message: 'Kies minstens één veld om aan te passen.', severity: 'error' })
      return
    }
    if (selectedIds.length > 10) {
      const ok = window.confirm(`Je staat op het punt ${selectedIds.length} items bij te werken. Doorgaan?`)
      if (!ok) return
    }

    setBulkLoading(true)
    try {
      const result = await apiFetch('/planning/bulk', {
        method: 'PATCH',
        token: token || undefined,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          workspaceId: currentWorkspace.id,
          itemIds: selectedIds,
          updates,
        }),
      })
      const updatedCount = Number(result.updatedCount || 0)
      setItems((prev) =>
        prev.map((it) => {
          if (!selectedIds.includes(it.id)) return it
          return {
            ...it,
            status: updates.status ?? it.status,
            priority: updates.priority ?? it.priority,
          }
        }),
      )
      setSelectedIds([])
      setLastSelectedId(null)
      setBulkStatus('')
      setBulkPriority('')
      setRefreshTick((v) => v + 1)
      setBulkToast({ message: `${updatedCount || selectedIds.length} items bijgewerkt.`, severity: 'success' })
    } catch (e) {
      setBulkToast({ message: 'Bulk update mislukt. Probeer opnieuw.', severity: 'error' })
      if (import.meta.env.DEV) {
        console.error('Failed to bulk update tasks:', e)
      }
    } finally {
      setBulkLoading(false)
    }
  }

  async function applyBulkDelete() {
    if (!canEdit) return
    if (!token || !currentWorkspace?.id) return
    if (selectedIds.length === 0) return
    const ok = window.confirm(
      `Je staat op het punt ${selectedIds.length} items te verwijderen. Dit kan niet ongedaan worden gemaakt.`,
    )
    if (!ok) return

    setBulkLoading(true)
    try {
      const result = await apiFetch('/planning/bulk-delete', {
        method: 'POST',
        token: token || undefined,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          workspaceId: currentWorkspace.id,
          itemIds: selectedIds,
        }),
      })
      const deletedCount = Number(result.deletedCount || 0)
      setItems((prev) => prev.filter((it) => !selectedIds.includes(it.id)))
      setSelectedIds([])
      setLastSelectedId(null)
      setRefreshTick((v) => v + 1)
      setBulkToast({ message: `${deletedCount || selectedIds.length} items verwijderd.`, severity: 'success' })
    } catch (e) {
      setBulkToast({ message: 'Bulk verwijderen mislukt. Probeer opnieuw.', severity: 'error' })
      if (import.meta.env.DEV) {
        console.error('Failed to bulk delete tasks:', e)
      }
    } finally {
      setBulkLoading(false)
    }
  }

  return (
    <Box sx={{ display: 'grid', gap: { xs: 1.5, sm: 2 } }}>
      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1} alignItems={{ xs: 'flex-start', sm: 'center' }} justifyContent="space-between">
        <Typography variant="h5" sx={{ fontWeight: 800, fontSize: { xs: '1.125rem', sm: '1.25rem' } }}>
          Taken-overzicht
        </Typography>
        <Typography variant="body2" color="text.secondary" sx={{ fontWeight: 500 }}>
          {todayLabel}
        </Typography>
      </Stack>

      <Paper sx={{ p: { xs: 1.5, sm: 2 } }}>
        <Stack direction="column" spacing={{ xs: 1.5, sm: 2 }} sx={{ '@media (min-width:900px)': { flexDirection: 'row', alignItems: 'center' } }}>
          <TextField
            fullWidth
            label="Zoeken"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            size="small"
            InputProps={{
              startAdornment: (
                <InputAdornment position="start">
                  <SearchIcon />
                </InputAdornment>
              ),
            }}
          />

          <TextField
            select
            label="Periode"
            value={dateFilter}
            onChange={(e) => setDateFilter(e.target.value as 'all' | 'today' | 'week' | 'month')}
            size="small"
            sx={{ width: { xs: '100%', md: 'auto' }, minWidth: { xs: '100%', md: 140 } }}
          >
            <MenuItem value="all">Alle dagen</MenuItem>
            <MenuItem value="today">Vandaag</MenuItem>
            <MenuItem value="week">Deze week</MenuItem>
            <MenuItem value="month">Maand</MenuItem>
          </TextField>

          {dateFilter === 'month' && (
            <TextField
              type="month"
              label="Selecteer maand"
              value={selectedMonth}
              onChange={(e) => setSelectedMonth(e.target.value)}
              size="small"
              InputLabelProps={{ shrink: true }}
              sx={{ width: { xs: '100%', md: 'auto' }, minWidth: { xs: '100%', md: 180 } }}
            />
          )}

          <TextField
            select
            label="Prioriteit"
            value={priority}
            onChange={(e) => setPriority(e.target.value as 'all' | ServerPlanningItem['priority'])}
            size="small"
            sx={{ width: { xs: '100%', md: 'auto' }, minWidth: { xs: '100%', md: 160 } }}
          >
            <MenuItem value="all">Alles</MenuItem>
            <MenuItem value="low">Low</MenuItem>
            <MenuItem value="medium">Medium</MenuItem>
            <MenuItem value="high">High</MenuItem>
          </TextField>

          <TextField
            select
            label="Status"
            value={status}
            onChange={(e) => setStatus(e.target.value as 'all' | ServerPlanningItem['status'])}
            size="small"
            sx={{ width: { xs: '100%', md: 'auto' }, minWidth: { xs: '100%', md: 180 } }}
          >
            <MenuItem value="all">Alles</MenuItem>
            <MenuItem value="todo">Todo</MenuItem>
            <MenuItem value="in_progress">In progress</MenuItem>
            <MenuItem value="done">Done</MenuItem>
          </TextField>
        </Stack>
      </Paper>

      {selectedIds.length > 0 && (
        <Paper variant="outlined" sx={{ p: 1.5 }}>
          <Stack
            direction={{ xs: 'column', sm: 'row' }}
            spacing={1.5}
            alignItems={{ xs: 'stretch', sm: 'center' }}
            useFlexGap
            flexWrap="wrap"
          >
            <Typography sx={{ fontWeight: 700 }}>{selectedIds.length} geselecteerd</Typography>
            <TextField
              label="Status"
              select
              size="small"
              value={bulkStatus}
              onChange={(e) => setBulkStatus(e.target.value as ServerPlanningItem['status'] | '')}
              sx={{ minWidth: 160 }}
              disabled={bulkLoading || !canEdit}
            >
              <MenuItem value="">Ongewijzigd</MenuItem>
              <MenuItem value="todo">Todo</MenuItem>
              <MenuItem value="in_progress">In progress</MenuItem>
              <MenuItem value="done">Done</MenuItem>
            </TextField>
            <TextField
              label="Prioriteit"
              select
              size="small"
              value={bulkPriority}
              onChange={(e) => setBulkPriority(e.target.value as ServerPlanningItem['priority'] | '')}
              sx={{ minWidth: 160 }}
              disabled={bulkLoading || !canEdit}
            >
              <MenuItem value="">Ongewijzigd</MenuItem>
              <MenuItem value="low">Low</MenuItem>
              <MenuItem value="medium">Medium</MenuItem>
              <MenuItem value="high">High</MenuItem>
            </TextField>
            <Button variant="contained" size="small" onClick={applyBulkUpdate} disabled={bulkLoading || !canEdit}>
              {bulkLoading ? 'Bezig...' : 'Toepassen'}
            </Button>
            <Button
              variant="outlined"
              color="error"
              size="small"
              onClick={applyBulkDelete}
              disabled={bulkLoading || !canEdit}
            >
              Verwijderen
            </Button>
            <Button
              variant="text"
              size="small"
              onClick={() => {
                setSelectedIds([])
                setLastSelectedId(null)
              }}
              disabled={bulkLoading || !canEdit}
            >
              Selectie wissen
            </Button>
          </Stack>
        </Paper>
      )}

      {grouped.map(([date, list]) => {
        const dateObj = dateFromYmdLocal(date)
        const dateLabel = dateObj.toLocaleDateString('nl-NL', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' })
        const isToday = date === today
        return (
          <Paper key={date} variant="outlined" sx={{ p: 2, border: isToday ? 2 : 1, borderColor: isToday ? 'primary.main' : 'divider' }}>
            <Stack direction="row" spacing={1} alignItems="center" justifyContent="space-between">
              <Typography sx={{ fontWeight: 900, color: isToday ? 'primary.main' : 'text.primary' }}>
                {dateLabel}
              </Typography>
              <Chip size="small" label={list.length} color={isToday ? 'primary' : 'default'} />
            </Stack>
          <Box sx={{ display: 'grid', gap: 1, mt: 1 }}>
            {list.map((it) => (
              <Paper
                key={it.id}
                variant="outlined"
                sx={{ p: 1.5, display: 'flex', gap: 2, alignItems: 'center' }}
              >
                <Checkbox
                  size="small"
                  checked={selectedIds.includes(it.id)}
                  onChange={(e) => {
                    const native = e.nativeEvent as MouseEvent
                    toggleSelection(it.id, e.target.checked, !!native.shiftKey)
                  }}
                  inputProps={{ 'aria-label': 'Selecteer taak' }}
                  disabled={!canEdit}
                />
                <Box sx={{ flex: 1, minWidth: 0 }}>
                  <Typography sx={{ fontWeight: 800 }} noWrap>
                    {it.start} – {it.end} • {it.title}
                  </Typography>
                  {it.notes && (
                    <Typography variant="body2" color="text.secondary" noWrap>
                      {it.notes}
                    </Typography>
                  )}
                </Box>
                <Chip
                  size="small"
                  label={it.priority === 'high' ? 'High' : it.priority === 'low' ? 'Low' : 'Medium'}
                  color={it.priority === 'high' ? 'error' : it.priority === 'low' ? 'default' : 'primary'}
                  variant={it.priority === 'low' ? 'outlined' : 'filled'}
                />
                <Chip
                  size="small"
                  label={it.status === 'done' ? 'Done' : it.status === 'in_progress' ? 'In progress' : 'Todo'}
                  color={it.status === 'done' ? 'success' : it.status === 'in_progress' ? 'warning' : 'default'}
                  variant="outlined"
                />
                <IconButton
                  aria-label="Open in planning"
                  onClick={() => navigate(`/planning?date=${encodeURIComponent(it.date)}`)}
                >
                  <EditOutlinedIcon />
                </IconButton>
              </Paper>
            ))}
          </Box>
        </Paper>
        )
      })}
      <Snackbar open={!!bulkToast} autoHideDuration={4000} onClose={() => setBulkToast(null)}>
        <Alert onClose={() => setBulkToast(null)} severity={bulkToast?.severity || 'success'} sx={{ width: '100%' }}>
          {bulkToast?.message}
        </Alert>
      </Snackbar>
    </Box>
  )
}


