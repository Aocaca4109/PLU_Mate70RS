#!/system/bin/sh
echo "== before =="
cat /sys/module/kernelsu/parameters/permissive_mode
cat /sys/module/kernelsu/parameters/permissive_domains
cat /sys/module/kernelsu/parameters/policy_store
echo "u:r:init:s0,u:r:toolbox:s0,u:r:zygote:s0,u:r:system_server:s0,u:r:shell:s0" > /sys/module/kernelsu/parameters/permissive_domains
/data/local/tmp/su_plu --policy-rebind 0x0
echo "== after =="
cat /sys/module/kernelsu/parameters/permissive_domains
cat /sys/module/kernelsu/parameters/policy_store
cat /sys/module/kernelsu/parameters/ksps_perm_types
