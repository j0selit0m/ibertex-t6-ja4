# -*- mode: ruby -*-
# T6 · Análisis de tráfico cifrado con JA4+ · Escenario Ibertex Logística
#
# Despliegue en un solo comando (Windows/macOS con VirtualBox):
#   vagrant up
#
# Qué hace:
#   1) Crea una VM Ubuntu 24.04 (8 GB RAM / 4 vCPU) en VirtualBox.
#   2) Instala Docker Engine + Compose v2, Wireshark/tshark 4.4+, tcpdump,
#      tcpreplay, Python 3, FoxIO ja4.py y módulos de kernel para iptables/SPAN.
#   3) Genera la PKI interna de Ibertex y levanta el laboratorio con `make up`.

Vagrant.configure("2") do |config|
  config.vm.box = "bento/ubuntu-24.04"
  config.vm.hostname = "ibertex-t6"
  config.vm.boot_timeout = 600

  # Carpeta compartida con permisos abiertos para logs y capturas desde Docker
  config.vm.synced_folder ".", "/vagrant"

  config.vm.provider "virtualbox" do |vb, override|
    vb.memory = 8192
    vb.cpus   = 4
    vb.customize ["modifyvm", :id, "--ioapic", "on"]
    override.vm.synced_folder ".", "/vagrant",
      mount_options: ["dmode=775", "fmode=664"]
  end

  config.vm.provider "vmware_desktop" do |v|
    v.vmx["memsize"] = "6144"
    v.vmx["numvcpus"] = "4"
  end

  # Aprovisionamiento base (se ejecuta en la creación inicial o con `vagrant provision`)
  config.vm.provision "base", type: "shell", path: "provision/provision.sh"

  # Arranque automático del laboratorio en cada `vagrant up`
  config.vm.provision "lab", type: "shell", run: "always",
    inline: "cd /vagrant && make up"
end
