# Script Zeek para detección en tiempo real con huellas JA4+ (Ibertex T6 · Ampliación)
# - Carga dinámica de /tmp/ja4db.tsv (convertido desde fingerprints/ja4db.csv)
# - Emite alertas estructuradas en notice.log al detectar:
#     1) Huellas JA4 de malware confirmadas (`malware`)
#     2) Huellas anómalas simuladas (`anomalous_sim`)
#     3) Correlación de tráfico externo con certificado autofirmado (issuer == subject)
# - Logs en formato JSON ISO-8601 para análisis y métricas reproducibles

@load base/frameworks/notice
@load base/frameworks/input
@load base/protocols/ssl
@load base/files/x509
@load policy/protocols/ssl/validate-certs

module Ibertex;

export {
    redef enum Notice::Type += {
        JA4_Malware_Match,
        JA4_Anomalous_Match,
        JA4_SelfSigned_External,
        JA4_QUIC_Observed,
    };

    type JA4Entry: record {
        label: string;
        category: string;
        ja4s: string &optional;
        ja4x: string &optional;
    };

    type JA4Idx: record {
        ja4: string;
    };

    global ja4_intel: table[string] of JA4Entry = table();
}

# Salida JSON ISO-8601 sin rotación horaria para correlación directa en benchmarks
redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_ISO8601;
redef Log::default_rotation_interval = 0 secs;
redef udp_inactivity_timeout = 3 secs;

# Activar también JA4X si el plugin lo soporta en esta versión
redef FINGERPRINT::JA4_enabled = T;
redef FINGERPRINT::JA4S_enabled = T;

const ja4_tsv_path = "/tmp/ja4db.tsv" &redef;

event zeek_init()
{
    Input::add_table([
        $source=ja4_tsv_path,
        $name="ibertex_ja4db",
        $idx=JA4Idx,
        $val=JA4Entry,
        $destination=ja4_intel,
        $mode=Input::REREAD
    ]);
}

function is_internal_ip(ip: addr): bool
{
    return (ip in 192.168.0.0/16 || ip in 10.0.0.0/8 || ip in 172.16.0.0/12);
}

event SSL::log_ssl(rec: SSL::Info)
{
    if ( ! rec?$ja4 || rec$ja4 == "" )
        return;

    local sni = rec?$server_name ? rec$server_name : "-";
    local ja4s_val = rec?$ja4s ? rec$ja4s : "-";

    if ( rec$ja4 in ja4_intel )
    {
        local entry = ja4_intel[rec$ja4];
        if ( entry$category == "malware" )
        {
            NOTICE([
                $note=JA4_Malware_Match,
                $id=rec$id,
                $uid=rec$uid,
                $msg=fmt("JA4 malware match [%s] ja4=%s ja4s=%s sni=%s", entry$label, rec$ja4, ja4s_val, sni),
                $sub=rec$ja4,
                $identifier=cat(rec$uid, "-", rec$ja4)
            ]);
        }
        else if ( entry$category == "anomalous_sim" )
        {
            NOTICE([
                $note=JA4_Anomalous_Match,
                $id=rec$id,
                $uid=rec$uid,
                $msg=fmt("JA4 perfil anomalo [%s] ja4=%s ja4s=%s sni=%s", entry$label, rec$ja4, ja4s_val, sni),
                $sub=rec$ja4,
                $identifier=cat(rec$uid, "-", rec$ja4)
            ]);
        }
    }

    if ( starts_with(rec$ja4, "q") )
    {
        NOTICE([
            $note=JA4_QUIC_Observed,
            $id=rec$id,
            $uid=rec$uid,
            $msg=fmt("JA4 QUIC observado ja4=%s sni=%s", rec$ja4, sni),
            $sub=rec$ja4,
            $identifier=cat(rec$uid, "-", rec$ja4)
        ]);
    }

    if ( rec?$validation_status && rec$validation_status == "self signed certificate" && ! is_internal_ip(rec$id$resp_h) )
    {
        NOTICE([
            $note=JA4_SelfSigned_External,
            $id=rec$id,
            $uid=rec$uid,
            $msg=fmt("Certificado autofirmado externo ja4=%s ja4s=%s sni=%s", rec$ja4, ja4s_val, sni),
            $sub=rec$ja4,
            $identifier=cat(rec$uid, "-selfsigned")
        ]);
    }
}
