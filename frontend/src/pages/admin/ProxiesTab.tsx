import { faCertificate, faPause, faPlay, faRotateRight, faSearch, faTrash } from '@fortawesome/free-solid-svg-icons';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { Center } from '@mantine/core';
import { useState } from 'react';
import { httpErrorToHuman } from '@/api/axios.ts';
import Button from '@/elements/buttons/Button.tsx';
import { AdminCan } from '@/elements/Can.tsx';
import Badge from '@/elements/data-display/Badge.tsx';
import Table, { TableData, TableRow } from '@/elements/data-display/Table.tsx';
import TableLink from '@/elements/data-display/TableLink.tsx';
import Select from '@/elements/input/Select.tsx';
import TextInput from '@/elements/input/TextInput.tsx';
import Group from '@/elements/layout/Group.tsx';
import ConfirmationModal from '@/elements/modals/ConfirmationModal.tsx';
import ContextMenu, { ContextMenuToggle } from '@/elements/overlays/ContextMenu.tsx';
import FormattedTimestamp from '@/elements/time/FormattedTimestamp.tsx';
import Code from '@/elements/typography/Code.tsx';
import Text from '@/elements/typography/Text.tsx';
import { useSearchablePaginatedTable } from '@/plugins/resource/useSearchablePaginatedTable.ts';
import { useAdminCan } from '@/plugins/usePermissions.ts';
import { useToast } from '@/providers/ToastProvider.tsx';
import {
  type AdminProxy,
  deleteAdminProxy,
  getAdminProxies,
  type ProxyStatusFilter,
  proxyStatusFilterSchema,
  renewAdminProxy,
  retryAdminProxy,
  retryAllFailedAdminProxies,
  toggleAdminProxy,
} from '../../api.ts';
import CertificateCell from '../../components/CertificateCell.tsx';
import StatusBadge from '../../components/StatusBadge.tsx';
import { useExtTranslations } from '../../translations.ts';

export default function ProxiesTab() {
  const { t: tExt } = useExtTranslations();
  const { addToast } = useToast();
  const canManage = useAdminCan('proxies.manage');

  const [status, setStatus] = useState<ProxyStatusFilter | null>(null);
  const [failing, setFailing] = useState(0);
  const [warningDays, setWarningDays] = useState(14);
  const [retryingAll, setRetryingAll] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<AdminProxy | null>(null);

  const { data, loading, error, search, setSearch, setPage, refetch } = useSearchablePaginatedTable({
    queryKey: ['dev.caloptreyx.reverseproxy', 'admin', 'proxies', status],
    deps: [status],
    fetcher: async (page, search) => {
      const result = await getAdminProxies(page, search, status);
      setFailing(result.failing);
      setWarningDays(result.certificateWarningDays);
      return result.proxies;
    },
    refetchInterval: 15000,
  });

  const doRetry = async (proxyUuid: string) => {
    try {
      await retryAdminProxy(proxyUuid);
      addToast(tExt('pages.server.toast.retrying', {}), 'success');
      refetch();
    } catch (msg) {
      addToast(httpErrorToHuman(msg), 'error');
    }
  };

  const doRetryAllFailed = async () => {
    if (retryingAll) return;
    setRetryingAll(true);
    try {
      const { retried } = await retryAllFailedAdminProxies();
      addToast(
        retried > 0
          ? tExt('pages.admin.proxies.retriedAll', { count: retried })
          : tExt('pages.admin.proxies.retriedNone', {}),
        retried > 0 ? 'success' : 'warning',
      );
      refetch();
    } catch (msg) {
      addToast(httpErrorToHuman(msg), 'error');
    }
    setRetryingAll(false);
  };

  const doToggle = async (proxy: AdminProxy) => {
    const nextEnabled = !proxy.enabled;
    try {
      const { warning } = await toggleAdminProxy(proxy.uuid, nextEnabled);
      addToast(
        warning ?? tExt(nextEnabled ? 'pages.server.toast.enabled' : 'pages.server.toast.disabled', {}),
        warning ? 'warning' : 'success',
      );
      refetch();
    } catch (msg) {
      addToast(httpErrorToHuman(msg), 'error');
    }
  };

  const doRenew = async (proxyUuid: string) => {
    try {
      await renewAdminProxy(proxyUuid);
      addToast(tExt('pages.server.toast.renewing', {}), 'success');
      refetch();
    } catch (msg) {
      addToast(httpErrorToHuman(msg), 'error');
    }
  };

  const doDelete = async () => {
    if (!deleteTarget) return;
    try {
      await deleteAdminProxy(deleteTarget.uuid);
      addToast(tExt('pages.server.toast.deleted', {}), 'success');
      setDeleteTarget(null);
      refetch();
    } catch (msg) {
      addToast(httpErrorToHuman(msg), 'error');
    }
  };

  return (
    <>
      <ConfirmationModal
        opened={!!deleteTarget}
        onClose={() => setDeleteTarget(null)}
        title={tExt('pages.server.deleteModal.title', {})}
        confirm={tExt('pages.server.button.delete', {})}
        onConfirmed={doDelete}
      >
        {deleteTarget ? tExt('pages.server.deleteModal.content', { domain: deleteTarget.domain }).md() : null}
      </ConfirmationModal>

      <Group justify='space-between' mb='md' wrap='wrap'>
        <Group gap='sm'>
          <Badge color={failing > 0 ? 'red' : 'green'} size='lg'>
            {tExt('pages.admin.proxies.failing', { count: failing })}
          </Badge>
          {failing > 0 && (
            <AdminCan action='proxies.manage'>
              <Button
                size='xs'
                variant='light'
                loading={retryingAll}
                leftSection={<FontAwesomeIcon icon={faRotateRight} />}
                onClick={doRetryAllFailed}
              >
                {tExt('pages.admin.proxies.retryAllFailed', {})}
              </Button>
            </AdminCan>
          )}
        </Group>
        <Group>
          <Select
            placeholder={tExt('pages.admin.proxies.allStatuses', {})}
            data={proxyStatusFilterSchema.options.map((value) => ({ value, label: tExt(`status.${value}`, {}) }))}
            value={status}
            onChange={(value) => {
              setStatus((value as ProxyStatusFilter | null) ?? null);
              setPage(1);
            }}
            clearable
            w={200}
          />
          <TextInput
            placeholder={tExt('pages.admin.proxies.search', {})}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            leftSection={<FontAwesomeIcon icon={faSearch} />}
            w={260}
          />
        </Group>
      </Group>

      <Table
        columns={[
          tExt('pages.server.table.domain', {}),
          tExt('pages.admin.proxies.server', {}),
          tExt('pages.server.table.target', {}),
          tExt('pages.server.table.status', {}),
          tExt('pages.server.table.certificate', {}),
          tExt('pages.server.table.created', {}),
          '',
        ]}
        loading={loading}
        error={error}
        pagination={data}
        onPageSelect={setPage}
        empty={
          <Center py='lg'>
            <Text c='dimmed'>{tExt('pages.admin.proxies.empty', {})}</Text>
          </Center>
        }
      >
        {data?.data.map((proxy) => (
          <ContextMenu
            key={proxy.uuid}
            items={[
              {
                type: 'action',
                icon: faRotateRight,
                label: tExt('pages.server.button.retry', {}),
                onClick: () => doRetry(proxy.uuid),
                color: 'gray',
                canAccess: canManage && proxy.enabled && (proxy.status === 'failed' || proxy.status === 'pending_dns'),
              },
              {
                type: 'action',
                icon: faCertificate,
                label: tExt('pages.server.button.renew', {}),
                onClick: () => doRenew(proxy.uuid),
                color: 'gray',
                canAccess:
                  canManage &&
                  proxy.enabled &&
                  proxy.certificateMode === 'letsencrypt' &&
                  proxy.certificateExpires !== null,
              },
              {
                type: 'action',
                icon: proxy.enabled ? faPause : faPlay,
                label: tExt(proxy.enabled ? 'pages.server.button.disable' : 'pages.server.button.enable', {}),
                onClick: () => doToggle(proxy),
                color: 'gray',
                canAccess: canManage,
              },
              {
                type: 'action',
                icon: faTrash,
                label: tExt('pages.server.button.delete', {}),
                onClick: () => setDeleteTarget(proxy),
                color: 'red',
                canAccess: canManage,
              },
            ]}
          >
            {({ items, openMenu }) => (
              <TableRow
                onContextMenu={(e) => {
                  e.preventDefault();
                  openMenu(e.clientX, e.clientY);
                }}
              >
                <TableData>
                  <Code>{proxy.domain}</Code>
                </TableData>
                <TableData>
                  <TableLink to={`/admin/servers/${proxy.server.uuid}`}>{proxy.server.name}</TableLink>
                  <Text size='xs' c='dimmed'>
                    {proxy.server.owner}
                  </Text>
                </TableData>
                <TableData>
                  {proxy.allocation ? (
                    <Code>
                      {proxy.forwardScheme}://{proxy.allocation.ipAlias ?? proxy.allocation.ip}:{proxy.allocation.port}
                    </Code>
                  ) : (
                    '-'
                  )}
                </TableData>
                <TableData>
                  <StatusBadge proxy={proxy} />
                </TableData>
                <TableData>
                  <CertificateCell proxy={proxy} warningDays={warningDays} />
                </TableData>
                <TableData>
                  <FormattedTimestamp timestamp={proxy.created} />
                </TableData>
                <ContextMenuToggle items={items} openMenu={openMenu} />
              </TableRow>
            )}
          </ContextMenu>
        ))}
      </Table>
    </>
  );
}
