"""Isolated single-peer Fabric gate with synthetic MSPs and canonical Antifraud chaincodes."""
import argparse
import base64
from binascii import Error as Base64Error
from copy import deepcopy
from pathlib import Path
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import yaml

from tempfile import TemporaryDirectory

GATEWAY = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fabric-samples', type=Path, required=True,
                        help='Local Fabric samples tree with Fabric 2.5 tools, config and CCAAS builder')
    parser.add_argument('--fabric-source', type=Path, default=GATEWAY.parent / 'antifraud-fabric',
                        help='Local Antifraud Fabric source with both chaincode dependencies installed')
    parser.add_argument('--evidence', type=Path, help='Write validated local transaction IDs to a new JSON file')
    args = parser.parse_args()
    if args.evidence and args.evidence.exists():
        parser.error('The evidence file already exists.')
    with TemporaryDirectory(prefix='antifraud-isolated-fabric-') as temporary:
        observed = prove(Path(temporary), args.fabric_samples.resolve(), args.fabric_source.resolve())
    if args.evidence:
        with args.evidence.open('x') as evidence:
            json.dump(observed, evidence, indent=2)
            evidence.write('\n')


def validated_peer_transactions(block, channel, number):
    """Return only valid endorser transactions from an exact peer block."""
    try:
        if int(block['header']['number']) != number:
            raise ValueError('Wrong peer block number')
        entries = block['data']['data']
        # Fabric BlockMetadataIndex.TRANSACTIONS_FILTER is a byte per entry.
        codes = base64.b64decode(block['metadata']['metadata'][2], validate=True)
        if not entries or len(codes) != len(entries):
            raise ValueError('Missing or incomplete peer transaction validation')
        records = []
        for item, code in zip(entries, codes):
            header = item['payload']['header']['channel_header']
            tx_id = header['tx_id']
            if header['channel_id'] != channel or header['type'] != 3:
                raise ValueError('Unexpected transaction channel or type')
            if code != 0 or not re.fullmatch(r'[0-9a-f]{64}', tx_id):
                raise ValueError('Transaction was not validly committed by the peer')
            records.append({'block': number, 'transactionId': tx_id, 'validationCode': code})
        return records
    except (KeyError, IndexError, TypeError, ValueError, Base64Error) as error:
        raise RuntimeError('Invalid committed peer block evidence.') from error


def prove(work, sample, infra):
    logs = work / 'logs'
    logs.mkdir()
    cfg = work / 'config'
    cfg.mkdir()
    env = {name: value for name, value in os.environ.items()
           if not name.startswith(('CORE_', 'ORDERER_', 'FABRIC_', 'ANTIFRAUD_FABRIC_'))}
    env['PATH'] = str(sample / 'bin') + ':' + env['PATH']
    env['FABRIC_LOGGING_SPEC'] = 'warn'
    env['COPYFILE_DISABLE'] = '1'
    names = ['orderer', 'admin', 'ordererops', 'peer', 'peerops', 'chaincodestream', 'qualification', 'identity']
    ports = {}
    reserved = []
    for name in names:
        sock = socket.socket()
        sock.bind(('127.0.0.1', 0))
        ports[name] = sock.getsockname()[1]
        reserved.append(sock)
    for sock in reserved:
        sock.close()

    def addr(name):
        return f'127.0.0.1:{ports[name]}'

    processes = []

    def run(command, *, cwd=work, overrides=None, timeout=40):
        task = dict(env, **(overrides or {}))
        print(command[0], ' '.join(command[1:3]), flush=True)
        return subprocess.check_output(command, cwd=cwd, env=task, text=True, timeout=timeout, stderr=subprocess.STDOUT)

    def start(label, command, *, cwd=work, overrides=None):
        file = (logs / f'fabric-{label}.log').open('w')
        child = subprocess.Popen(command, cwd=cwd, env=dict(env, **(overrides or {})), stdout=file, stderr=subprocess.STDOUT)
        file.close()
        processes.append(child)
        return child

    def ready(child, label, address):
        host, port = address.split(':')
        for _ in range(75):
            if child.poll() is not None:
                raise RuntimeError((logs / f'fabric-{label}.log').read_text()[-3500:])
            try:
                with socket.create_connection((host, int(port)), 0.2):
                    return
            except OSError:
                time.sleep(0.2)
        raise RuntimeError(f'{label} did not listen.')

    configtx = yaml.safe_load((sample / 'test-network-nano-bash/configtx.yaml').read_text())
    profile = configtx['Profiles']['ChannelUsingRaft']
    orderer = profile['Orderer']
    orderer['Organizations'][0]['OrdererEndpoints'] = [addr('orderer')]
    orderer['EtcdRaft']['Consenters'] = deepcopy(orderer['EtcdRaft']['Consenters'][:1])
    orderer['EtcdRaft']['Consenters'][0]['Port'] = ports['orderer']
    orderer['EtcdRaft']['Options']['TickInterval'] = '500ms'
    profile['Application']['Organizations'] = profile['Application']['Organizations'][:1]
    for org in profile['Application']['Organizations']:
        for peer in org.get('AnchorPeers', []):
            peer['Port'] = ports['peer']
            peer['Host'] = '127.0.0.1'
    configtx['Profiles'] = {'AntifraudLocal': profile}
    (work / 'configtx.yaml').write_text(yaml.safe_dump(configtx))
    for name in ('orderer.yaml', 'core.yaml'):
        shutil.copyfile(sample / 'config' / name, cfg / name)
    core = yaml.safe_load((cfg/'core.yaml').read_text())
    core['chaincode']['externalBuilders'][0]['path'] = str(sample/'builders/ccaas')
    core['vm']['endpoint'] = ''
    (cfg/'core.yaml').write_text(yaml.safe_dump(core))
    orderer_config = yaml.safe_load((cfg/'orderer.yaml').read_text())
    orderer_config['General']['ListenAddress'] = '127.0.0.1'
    (cfg/'orderer.yaml').write_text(yaml.safe_dump(orderer_config))
    crypto = yaml.safe_load((sample / 'test-network-nano-bash/crypto-config.yaml').read_text())
    crypto['OrdererOrgs'][0]['Specs'] = crypto['OrdererOrgs'][0]['Specs'][:1]
    crypto['PeerOrgs'] = crypto['PeerOrgs'][:1]
    crypto['PeerOrgs'][0]['Template']['Count'] = 1
    (work / 'crypto.yaml').write_text(yaml.safe_dump(crypto))

    orderer_msp = work/'crypto-config/ordererOrganizations/example.com/orderers/orderer.example.com'
    peer_msp = work/'crypto-config/peerOrganizations/org1.example.com/peers/peer0.org1.example.com'
    admin_msp = work/'crypto-config/peerOrganizations/org1.example.com/users/Admin@org1.example.com/msp'
    channels = {'qualification':'qualification-education-na','identity':'identity-global'}
    try:
        run(['cryptogen', 'generate', '--config', 'crypto.yaml'])
        for channel in channels.values():
            run(['configtxgen','-profile','AntifraudLocal','-outputBlock',str(work/f'{channel}.block'),'-channelID',channel],
                overrides={'FABRIC_CFG_PATH':str(work)})
        env['FABRIC_CFG_PATH'] = str(cfg)
        orderer_proc = start('orderer',['orderer'],overrides={
            'ORDERER_GENERAL_LISTENPORT':str(ports['orderer']),
            'ORDERER_GENERAL_LOCALMSPID':'OrdererMSP','ORDERER_GENERAL_LOCALMSPDIR':str(orderer_msp/'msp'),
            'ORDERER_GENERAL_TLS_ENABLED':'true','ORDERER_GENERAL_TLS_PRIVATEKEY':str(orderer_msp/'tls/server.key'),
            'ORDERER_GENERAL_TLS_CERTIFICATE':str(orderer_msp/'tls/server.crt'),
            'ORDERER_GENERAL_TLS_ROOTCAS':f'[{orderer_msp}/tls/ca.crt]',
            'ORDERER_GENERAL_BOOTSTRAPMETHOD':'none','ORDERER_CHANNELPARTICIPATION_ENABLED':'true',
            'ORDERER_FILELEDGER_LOCATION':str(work/'ledger/orderer'),
            'ORDERER_CONSENSUS_WALDIR':str(work/'wal'),'ORDERER_CONSENSUS_SNAPDIR':str(work/'snap'),
            'ORDERER_OPERATIONS_LISTENADDRESS':addr('ordererops'),'ORDERER_ADMIN_LISTENADDRESS':addr('admin'),
        })
        ready(orderer_proc,'orderer',addr('admin'))
        for channel in channels.values():
            membership = run(['osnadmin','channel','join','--channelID',channel,'--config-block',str(work/f'{channel}.block'),'-o',addr('admin')])
            print(membership,flush=True)
            assert '201' in membership
        peer_runtime = {
            'CORE_PEER_TLS_ENABLED':'true','CORE_PEER_TLS_CERT_FILE':str(peer_msp/'tls/server.crt'),
            'CORE_PEER_TLS_KEY_FILE':str(peer_msp/'tls/server.key'),
            'CORE_PEER_TLS_ROOTCERT_FILE':str(peer_msp/'tls/ca.crt'),
            'CORE_PEER_ID':'peer0.org1.example.com','CORE_PEER_ADDRESS':addr('peer'),
            'CORE_PEER_LISTENADDRESS':addr('peer'),'CORE_PEER_CHAINCODEADDRESS':addr('chaincodestream'),
            'CORE_PEER_CHAINCODELISTENADDRESS':addr('chaincodestream'),
            'CORE_PEER_GOSSIP_EXTERNALENDPOINT':addr('peer'),'CORE_PEER_LOCALMSPID':'Org1MSP',
            'CORE_PEER_MSPCONFIGPATH':str(peer_msp/'msp'),'CORE_OPERATIONS_LISTENADDRESS':addr('peerops'),
            'CORE_PEER_FILESYSTEMPATH':str(work/'ledger/peer'),'CORE_LEDGER_SNAPSHOTS_ROOTDIR':str(work/'peer-snapshots'),
        }
        peer_proc=start('peer',['peer','node','start'],overrides=peer_runtime)
        ready(peer_proc,'peer',addr('peer'))
        cli = dict(peer_runtime, CORE_PEER_MSPCONFIGPATH=str(admin_msp))
        orderer_cli = ['-o',addr('orderer'),'--ordererTLSHostnameOverride','orderer.example.com','--tls','--cafile',str(orderer_msp/'tls/ca.crt')]
        peer_cli = ['--peerAddresses',addr('peer'),'--tlsRootCertFiles',str(peer_msp/'tls/ca.crt')]
        for kind, channel in channels.items():
            cc=f'{kind}-evidence-sc'
            name=f'{cc}_1.0'
            archive=work/f'{cc}.tgz'
            run(['peer','channel','join','-b',str(work/f'{channel}.block')],overrides=cli)
            run(['bash',str(infra/'scripts/package-ccaas.sh'),name,addr(kind),'false',str(archive)])
            id=run(['peer','lifecycle','chaincode','calculatepackageid',str(archive)],overrides=cli).strip()
            assert id.startswith(name+':')
            run(['peer','lifecycle','chaincode','install',str(archive)],overrides=cli)
            proc=start(kind,['node','node_modules/fabric-shim/cli.js','server','--chaincode-address',addr(kind),'--chaincode-id',id],
                cwd=infra/'chaincode'/kind)
            ready(proc,kind,addr(kind))
            schema=['--channelID',channel,'--name',cc,'--version','1.0','--sequence','1','--signature-policy',"OR('Org1MSP.member')"]
            run(['peer','lifecycle','chaincode','approveformyorg',*orderer_cli,*schema,'--package-id',id],overrides=cli)
            run(['peer','lifecycle','chaincode','commit',*orderer_cli,*peer_cli,*schema],overrides=cli)
            print(run(['peer','lifecycle','chaincode','querycommitted','--channelID',channel,'--name',cc],overrides=cli),flush=True)
        cert,= (admin_msp/'signcerts').glob('*.pem')
        key,= (admin_msp/'keystore').iterdir()
        expected_path = work / 'gateway-transactions.json'
        gateway_env={
            'ANTIFRAUD_FABRIC_TEST_EVIDENCE': str(expected_path),
            'ANTIFRAUD_FABRIC_PEER_ENDPOINT':addr('peer'),'ANTIFRAUD_FABRIC_PEER_HOST_ALIAS':'peer0.org1.example.com',
            'ANTIFRAUD_FABRIC_TLS_ROOT_CERT':str(peer_msp/'tls/ca.crt'),'ANTIFRAUD_FABRIC_MSP_ID':'Org1MSP',
            'ANTIFRAUD_FABRIC_CERTIFICATE':str(cert),'ANTIFRAUD_FABRIC_PRIVATE_KEY':str(key),
        }
        test_timeout = 300 if env.get('ANTIFRAUD_TEST_QUALIFICATION_PERSONAL_ROOT') else 120
        print(run(['npm','run','test:local-network'],cwd=GATEWAY,overrides=gateway_env,timeout=test_timeout),flush=True)
        expected = json.loads(expected_path.read_text())
        observed = {}
        for channel in channels.values():
            blocks = ['newest']
            positions = []
            for selector in blocks:
                block_path = work / f'{channel}-{selector}.block'
                run(['peer','channel','fetch',selector,str(block_path),'-c',channel,*orderer_cli],overrides=cli)
                decoded = block_path.with_suffix('.json')
                run(['configtxlator','proto_decode','--type','common.Block','--input',str(block_path),'--output',str(decoded)],overrides=cli)
                block = json.loads(decoded.read_text())
                number = int(block['header']['number'])
                if selector == 'newest':
                    count = len(expected[channel])
                    if not 1 <= count <= 10 or number < count:
                        raise RuntimeError('Invalid expected block count for the isolated gate.')
                    blocks.extend(str(number - offset) for offset in range(1, count))
                for item in block['data']['data']:
                    header = item['payload']['header']['channel_header']
                    transaction_id = header['tx_id']
                    if header['channel_id'] != channel:
                        raise RuntimeError('The orderer returned a transaction from a different channel.')
                    positions.append({'block': number, 'transactionId': transaction_id})
            positions.sort(key=lambda item: item['block'])
            if [item['transactionId'] for item in positions] != expected[channel]:
                raise RuntimeError('Orderer blocks do not match the Gateway transaction IDs.')
            validated = []
            for number in sorted({item['block'] for item in positions}):
                block_path = work / f'{channel}-{number}-peer.block'
                # No orderer endpoint selects the configured peer's Deliver service.
                run(['peer','channel','fetch',str(number),str(block_path),'-c',channel],overrides=cli)
                decoded = block_path.with_suffix('.json')
                run(['configtxlator','proto_decode','--type','common.Block','--input',str(block_path),'--output',str(decoded)],overrides=cli)
                validated.extend(validated_peer_transactions(json.loads(decoded.read_text()), channel, number))
            if [(item['block'], item['transactionId']) for item in validated] != [
                (item['block'], item['transactionId']) for item in positions
            ]:
                raise RuntimeError('Committed peer blocks do not match the orderer evidence.')
            observed[channel] = validated
        return observed

    except subprocess.CalledProcessError as e:
        print(e.output[-6000:],file=sys.stderr)
        raise
    finally:
        for proc in reversed(processes):
            if proc.poll() is None:
                proc.terminate()
        for proc in processes:
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == '__main__':
    main()
