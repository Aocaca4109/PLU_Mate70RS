#!/system/bin/sh
echo "== before =="
cat /sys/module/kernelsu/parameters/permissive_domains
echo "== write =="
echo "u:r:init:s0,u:r:toolbox:s0,u:r:zygote:s0,u:r:system_server:s0,u:r:shell:s0,u:r:untrusted_app:s0,u:r:untrusted_app_27:s0,u:r:untrusted_app_29:s0,u:r:untrusted_app_30:s0,u:r:untrusted_app_32:s0" > /sys/module/kernelsu/parameters/permissive_domains
/data/local/tmp/su_plu --policy-rebind 0x0
echo "== after =="
cat /sys/module/kernelsu/parameters/permissive_domains
cat /sys/module/kernelsu/parameters/ksps_perm_types
echo FIX_APP_DONE
