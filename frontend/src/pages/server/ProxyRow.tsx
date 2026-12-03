import {
  faArrowUpRightFromSquare,
  faCertificate,
  faPause,
  faPen,
  faPlay,
  faPlug,
  faRotateRight,
  faTrash,
} from '@fortawesome/free-solid-svg-icons';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { ActionIcon } from '@mantine/core';
import { useState } from 'react';
import { httpErrorToHuman } from '@/api/axios.ts';
import CopyOnClick from '@/elements/CopyOnClick.tsx';
import Badge from '@/elements/data-display/Badge.tsx';
import { TableData, TableRow } from '@/elements/data-display/Table.tsx';
import Group from '@/elements/layout/Group.tsx';
import Stack from '@/elements/layout/Stack.tsx';
import ConfirmationModal from '@/elements/modals/ConfirmationModal.tsx';
import ContextMenu, { ContextMenuToggle } from '@/elements/overlays/ContextMenu.tsx';
import Tooltip from '@/elements/overlays/Tooltip.tsx';
import FormattedTimestamp from '@/elements/time/FormattedTimestamp.tsx';
import Code from '@/elements/typography/Code.tsx';
import { useServerCan } from '@/plugins/usePermissions.ts';
import { useToast } from '@/providers/ToastProvider.tsx';
import {
  deleteProxy,
  renewProxy,
  type ReverseProxy,
  retryProxy,
  type ServerProxies,
  testProxyUpstream,
  toggleProxy,
  type UpstreamTestResult,
} from '../../api.ts';
import CertificateCell from '../../components/CertificateCell.tsx';
import StatusBadge from '../../components/StatusBadge.tsx';
import { useExtTranslations } from '../../translations.ts';
import ProxyModal from './ProxyModal.tsx';

export default function ProxyRow({
  proxy,
  serverUuid,
  options,
  onChanged,
}: {
  proxy: ReverseProxy;
  serverUuid: string;
  options: ServerProxies['options'];
  onChanged: () => void;
}) {
  const { t: tExt } = useExtTranslations();
  const { addToast } = useToast();

  const [openModal, setOpenModal] = useState<'edit' | 'delete' | null>(null);
  const [testingUpstream, setTestingUpstream] = useState(false);
  const [upstreamResult, setUpstreamResult] = useState<UpstreamTestResult | null>(null);
  const [toggling, setToggling] = useState(false);
  const [renewing, setRenewing] = useState(false);

  const canRead = useServerCan('proxies.read');
  const canUpdate = useServerCan('proxies.update');
  const canDelete = useServerCan('proxies.delete');

  const url = `${proxy.certificateMode === 'http' ? 'http' : 'https'}://${proxy.domain}`;
  const isActive = proxy.enabled && proxy.status === 'live';

  const doRetry = async () => {
    try {
      await retryProxy(serverUuid, proxy.uuid);
      addToast(tExt('pages.server.toast.retrying', {}), 'success');
      onChanged();
    } catch (msg) {
      addToast(httpErrorToHuman(msg), 'error');
    }
  };

  const doRenew = async () => {
    if (renewing) return;
    setRenewing(true);
    try {
      await renewProxy(serverUuid, proxy.uuid);
      addToast(tExt('pages.server.toast.renewing', {}), 'success');
      onChanged();
    } catch (msg) {
      addToast(httpErrorToHuman(msg), 'error');
    }
    setRenewing(false);
  };

  const doToggle = async () => {
    if (toggling) return;
    setToggling(true);
    const nextEnabled = !proxy.enabled;
    try {
      const { warning } = await toggleProxy(serverUuid, proxy.uuid, nextEnabled);
      addToast(
        warning ?? tExt(nextEnabled ? 'pages.server.toast.enabled' : 'pages.server.toast.disabled', {}),
        warning ? 'warning' : 'success',
      );
      onChanged();
    } catch (msg) {
      addToast(httpErrorToHuman(msg), 'error');
    }
    setToggling(false);
  };

  const doTestUpstream = async () => {
    if (testingUpstream) return;
    setTestingUpstream(true);
    try {
      const result = await testProxyUpstream(serverUuid, proxy.uuid);
      setUpstreamResult(result);
      addToast(result.message, result.reachable ? 'success' : 'warning');
    } catch (msg) {
      addToast(httpErrorToHuman(msg), 'error');
    }
    setTestingUpstream(false);
  };

  const doDelete = async () => {
    try {
      await deleteProxy(serverUuid, proxy.uuid);
      addToast(tExt('pages.server.toast.deleted', {}), 'success');
      setOpenModal(null);
      onChanged();
    } catch (msg) {
      addToast(httpErrorToHuman(msg), 'error');
    }
  };

  return (
    <>
      <ProxyModal
        opened={openModal === 'edit'}
        onClose={() => setOpenModal(null)}
        serverUuid={serverUuid}
        options={options}
        proxy={proxy}
        onSaved={onChanged}
      />
      <ConfirmationModal
        opened={openModal === 'delete'}
        onClose={() => setOpenModal(null)}
        title={tExt('pages.server.deleteModal.title', {})}
        confirm={tExt('pages.server.button.delete', {})}
        onConfirmed={doDelete}
      >
        {tExt('pages.server.deleteModal.content', { domain: proxy.domain }).md()}
      </ConfirmationModal>

      <ContextMenu
        items={[
          {
            type: 'action',
            icon: faRotateRight,
            label: tExt('pages.server.button.retry', {}),
            onClick: doRetry,
            color: 'gray',
            canAccess: canUpdate && proxy.enabled && (proxy.status === 'failed' || proxy.status === 'pending_dns'),
          },
          {
            type: 'action',
            icon: faCertificate,
            label: tExt('pages.server.button.renew', {}),
            onClick: doRenew,
            loading: renewing,
            color: 'gray',
            canAccess:
              canUpdate &&
              proxy.enabled &&
              proxy.certificateMode === 'letsencrypt' &&
              proxy.certificateExpires !== null,
          },
          {
            type: 'action',
            icon: faPlug,
            label: tExt('pages.server.button.testUpstream', {}),
            onClick: doTestUpstream,
            loading: testingUpstream,
            color: 'gray',
            canAccess: canRead || canUpdate,
          },
          {
            type: 'action',
            icon: proxy.enabled ? faPause : faPlay,
            label: tExt(proxy.enabled ? 'pages.server.button.disable' : 'pages.server.button.enable', {}),
            onClick: doToggle,
            loading: toggling,
            color: 'gray',
            canAccess: canUpdate,
          },
          {
            type: 'action',
            icon: faPen,
            label: tExt('pages.server.button.edit', {}),
            onClick: () => setOpenModal('edit'),
            color: 'gray',
            canAccess: canUpdate,
          },
          {
            type: 'action',
            icon: faTrash,
            label: tExt('pages.server.button.delete', {}),
            onClick: () => setOpenModal('delete'),
            color: 'red',
            canAccess: canDelete,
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
              <Group gap='xs' wrap='nowrap'>
                <CopyOnClick content={url}>
                  <Code>{proxy.domain}</Code>
                </CopyOnClick>
                {isActive && (
                  <Tooltip label={tExt('pages.server.button.openUrl', {})}>
                    <ActionIcon
                      component='a'
                      href={url}
                      target='_blank'
                      rel='noopener noreferrer'
                      variant='subtle'
                      size='xs'
                      aria-label={tExt('pages.server.button.openUrl', {})}
                    >
                      <FontAwesomeIcon icon={faArrowUpRightFromSquare} size='xs' />
                    </ActionIcon>
                  </Tooltip>
                )}
              </Group>
            </TableData>

            <TableData>
              <Stack gap={4} align='flex-start'>
                {proxy.allocation ? (
                  <Code>
                    {proxy.forwardScheme}://{proxy.allocation.ipAlias ?? proxy.allocation.ip}:{proxy.allocation.port}
                  </Code>
                ) : (
                  <Tooltip label={tExt('pages.server.tooltip.noAllocation', {})}>
                    <Badge color='yellow'>-</Badge>
                  </Tooltip>
                )}
                {upstreamResult && (
                  <Tooltip label={upstreamResult.message} multiline w={300}>
                    <Badge color={upstreamResult.reachable ? 'green' : 'yellow'} size='xs'>
                      {upstreamResult.reachable
                        ? tExt('pages.server.upstream.reachable', { ms: upstreamResult.latencyMs ?? 0 })
                        : tExt('pages.server.upstream.unreachable', {})}
                    </Badge>
                  </Tooltip>
                )}
              </Stack>
            </TableData>

            <TableData>
              <StatusBadge proxy={proxy} />
            </TableData>

            <TableData>
              <CertificateCell proxy={proxy} warningDays={options.certificateWarningDays} />
            </TableData>

            <TableData>
              <FormattedTimestamp timestamp={proxy.created} />
            </TableData>

            <ContextMenuToggle items={items} openMenu={openMenu} />
          </TableRow>
        )}
      </ContextMenu>
    </>
  );
}
