# Imports                                                                                                              #
import os
from socket import *
import struct
import time
import select


# #################################################################################################################### #
# Class IcmpHelperLibrary                                                                                              #
# #################################################################################################################### #
class IcmpHelperLibrary:
    # ################################################################################################################ #
    # Class IcmpPacket                                                                                                 #
    #                                                                                                                  #
    # References:                                                                                                      #
    # https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml                                           #
    #                                                                                                                  #
    # ################################################################################################################ #

    __DEBUG_IcmpHelperLibrary = False                  # Allows for debug output


    # ################################################################################################################ #
    # IcmpHelperLibrary Private Functions                                                                              #
    # ################################################################################################################ #
    def __sendIcmpEchoRequest(self, host):
        print("sendIcmpEchoRequest Started...") if self.__DEBUG_IcmpHelperLibrary else 0

        # Track ping performance #TODO: If time, wrap this in a __sendPings(self,n) function that returns stats
        valid_replies = 0
        invalid_replies = 0
        sum_rtt = 0
        min_rtt = float('inf')
        max_rtt = float('-inf')

        for i in range(4):
            # Initialize packet
            icmpPacket = IcmpHelperLibrary.IcmpPacket()

            # Generate unique identifier and limit to 16 bits per ICMP header standards
            packetIdentifier = (time.time_ns() & 0xffff)

            # Set packet sequence number for later identification
            packetSequenceNumber = i

            # Build ICMP for IP payload
            icmpPacket.buildPacket_echoRequest(packetIdentifier, packetSequenceNumber)
            icmpPacket.setIcmpTarget(host)

            # Send ping
            icmpPacket.sendEchoRequest()

            # Update performance metrics
            if icmpPacket.getReceivedValidReply():
                valid_replies += 1
            else:
                invalid_replies += 1

            sum_rtt += icmpPacket.getRTT()
            min_rtt = min(min_rtt, icmpPacket.getRTT())
            max_rtt = max(max_rtt, icmpPacket.getRTT())

            # Print raw hex values for debugging
            icmpPacket.printIcmpPacket_hex() if self.__DEBUG_IcmpHelperLibrary else 0

        # Print summary statistics after all requests sent #TODO: If time, wrap in __printPingPerf() function that takes __sendPings() output
        print(f"\n---------- Echo Reply Request Performance ----------\n"
              f"Requests sent: {valid_replies + invalid_replies}\t\t"
              f"Minimum RTT: {min_rtt:.0f}\n"
              f"Valid replies: {valid_replies}\t\t"
              f"Average RTT: {(sum_rtt/(valid_replies + invalid_replies)):.2f}\n"
              f"Packet loss: {(1 - (valid_replies/(valid_replies + invalid_replies)))*100:.1f}%\t\t"
              f"Maximum RTT: {max_rtt:.0f}"
              )


    def __sendIcmpTraceRoute(self, host):
        print("sendIcmpTraceRoute Started...") if self.__DEBUG_IcmpHelperLibrary else 0
        # TODO: Task 5 Build code for trace route here
        # Will need a while loop - check return codes from icmpPacket?
        # Copy/paste most of the above function
        # Wrap the ping and print statements first so it is all a little cleaner and easier to read
        icmpPacket = IcmpHelperLibrary.IcmpPacket(ttl=1)

        # Generate unique identifier and limit to 16 bits per ICMP header standards
        packetIdentifier = (time.time_ns() & 0xffff)

        # Set packet sequence number for later identification
        packetSequenceNumber = 1

        # Build ICMP for IP payload
        icmpPacket.buildPacket_echoRequest(packetIdentifier, packetSequenceNumber)
        icmpPacket.setIcmpTarget(host)

        # Send ping
        icmpPacket.sendEchoRequest()

    # ################################################################################################################ #
    # IcmpHelperLibrary Public Functions                                                                               #
    # ################################################################################################################ #
    def sendPing(self, targetHost):
        print("ping Started...") if self.__DEBUG_IcmpHelperLibrary else 0
        self.__sendIcmpEchoRequest(targetHost)

    def traceRoute(self, targetHost):
        print("traceRoute Started...") if self.__DEBUG_IcmpHelperLibrary else 0
        self.__sendIcmpTraceRoute(targetHost)

    # noinspection none-function-assignment
    class IcmpPacket:
        # ############################################################################################################ #
        # IcmpPacket Class Scope Variables                                                                             #
        # ############################################################################################################ #

        __DEBUG_IcmpPacket = True      # Allows for debug output
        ICMPCodes = {  # From: https://www.iana.org/assignments/icmp-parameters#icmp-parameters-codes-0
            0: {
                0: "Valid Reply"
            },
            3: {
                0: "Net Unreachable",
                1: "Host Unreachable",
                2: "Protocol Unreachable",
                3: "Port Unreachable",
                4: "Fragmentation Needed and Don't Fragment was Set",
                5: "Source Route Failed",
                6: "Destination Network Unknown",
                7: "Destination Host Unknown",
                8: "Source Host Isolated",
                9: "Communication with Destination Network is Administratively Prohibited",
                10: "Communication with Destination Host is Administratively Prohibited",
                11: "Destination Network Unreachable for Type of Service",
                12: "Destination Host Unreachable for Type of Service",
                13: "Communication Administratively Prohibited",
                14: "Host Precedence Violation",
                15: "Precedence cutoff in effect"
            },
            11: {
                0: "Time to Live Exceeded in Transit",
                1: "Fragment Reassembly Time Exceeded"
            }
        }

        # ############################################################################################################ #
        # IcmpPacket Constructors                                                                            #
        # ############################################################################################################ #
        def __init__(self, ttl = 255):
            self.__icmpTarget = ""  # Remote Host
            self.__destinationIpAddress = ""  # Remote Host IP Address
            self.__header = b''  # Header after byte packing
            self.__data = b''  # Data after encoding
            self.__dataRaw = ""  # Raw string data before encoding
            self.__icmpType = 0  # Valid values are 0-255 (unsigned int, 8 bits)
            self.__icmpCode = 0  # Valid values are 0-255 (unsigned int, 8 bits)
            self.__packetChecksum = 0  # Valid values are 0-65535 (unsigned short, 16 bits)
            self.__packetIdentifier = 0  # Valid values are 0-65535 (unsigned short, 16 bits)
            self.__packetSequenceNumber = 0  # Valid values are 0-65535 (unsigned short, 16 bits)
            self.__ipTimeout = 30
            self.__ttl = ttl  # Time to live
            self.__pingSendTime = None  # Timestamp of Echo Request
            self.__RTT = 0  # RTT for request and response
            self.__receivedValidReply = False  # Was echo request successful


        # ############################################################################################################ #
        # IcmpPacket Class Getters                                                                                     #
        # ############################################################################################################ #
        def getIcmpTarget(self):
            return self.__icmpTarget

        def getDataRaw(self):
            return self.__dataRaw

        def getIcmpType(self):
            return self.__icmpType

        def getIcmpCode(self):
            return self.__icmpCode

        def getPacketChecksum(self):
            return self.__packetChecksum

        def getPacketIdentifier(self):
            return self.__packetIdentifier

        def getPacketSequenceNumber(self):
            return self.__packetSequenceNumber

        def getTtl(self):
            return self.__ttl

        def getPingSendTime(self):
            return self.__pingSendTime

        def getRTT(self):
            return self.__RTT

        def getReceivedValidReply(self):
            return self.__receivedValidReply

        # ############################################################################################################ #
        # IcmpPacket Class Setters                                                                                     #
        # ############################################################################################################ #
        def setIcmpTarget(self, icmpTarget):
            self.__icmpTarget = icmpTarget

            # Only attempt to get destination address if it is not whitespace
            if len(self.__icmpTarget.strip()) > 0:
                self.__destinationIpAddress = gethostbyname(self.__icmpTarget.strip())

        def setIcmpType(self, icmpType):
            self.__icmpType = icmpType

        def setIcmpCode(self, icmpCode):
            self.__icmpCode = icmpCode

        def setPacketChecksum(self, packetChecksum):
            self.__packetChecksum = packetChecksum

        def setPacketIdentifier(self, packetIdentifier):
            self.__packetIdentifier = packetIdentifier

        def setPacketSequenceNumber(self, sequenceNumber):
            self.__packetSequenceNumber = sequenceNumber

        def setTtl(self, ttl):
            self.__ttl = ttl

        def setPingSendTime(self, timestamp):
            self.__pingSendTime = timestamp

        def setRTT(self, RTT):
            self.__RTT = RTT

        # ############################################################################################################ #
        # IcmpPacket Class Private Functions                                                                           #
        # ############################################################################################################ #
        def __recalculateChecksum(self):
            print("calculateChecksum Started...") if self.__DEBUG_IcmpPacket else 0
            packetAsByteData = b''.join([self.__header, self.__data])
            checksum = 0

            # This checksum function will work with pairs of values with two separate 16 bit segments. Any remaining
            # 16 bit segment will be handled on the upper end of the 32 bit segment.
            countTo = (len(packetAsByteData) // 2) * 2

            # Calculate checksum for all paired segments
            print(f'{"Count":10} {"Value":10} {"Sum":10}') if self.__DEBUG_IcmpPacket else 0
            count = 0
            while count < countTo:
                thisVal = packetAsByteData[count + 1] * 256 + packetAsByteData[count]
                checksum = checksum + thisVal
                checksum = checksum & 0xffffffff        # Capture 16 bit checksum as 32 bit value
                print(f'{count:10} {hex(thisVal):10} {hex(checksum):10}') if self.__DEBUG_IcmpPacket else 0
                count = count + 2

            # Calculate checksum for remaining segment (if there are any)
            if countTo < len(packetAsByteData):
                thisVal = packetAsByteData[len(packetAsByteData) - 1]
                checksum = checksum + thisVal
                checksum = checksum & 0xffffffff        # Capture as 32 bit value
                print(count, "\t", hex(thisVal), "\t", hex(checksum)) if self.__DEBUG_IcmpPacket else 0

            # Add 1's Complement Rotation to original checksum
            checksum = (checksum >> 16) + (checksum & 0xffff)   # Rotate and add to base 16 bits
            checksum = (checksum >> 16) + checksum              # Rotate and add

            answer = ~checksum                  # Invert bits
            answer = answer & 0xffff            # Trim to 16 bit value
            answer = answer >> 8 | (answer << 8 & 0xff00)
            print("Checksum: ", hex(answer)) if self.__DEBUG_IcmpPacket else 0

            self.setPacketChecksum(answer)

        def __packHeader(self):
            # The following header is based on http://www.networksorcery.com/enp/protocol/icmp/msg8.htm
            # Type = 8 bits
            # Code = 8 bits
            # ICMP Header Checksum = 16 bits
            # Identifier = 16 bits
            # Sequence Number = 16 bits
            self.__header = struct.pack("!BBHHH",
                                   self.getIcmpType(),              #  8 bits / 1 byte  / Format code B
                                   self.getIcmpCode(),              #  8 bits / 1 byte  / Format code B
                                   self.getPacketChecksum(),        # 16 bits / 2 bytes / Format code H
                                   self.getPacketIdentifier(),      # 16 bits / 2 bytes / Format code H
                                   self.getPacketSequenceNumber()   # 16 bits / 2 bytes / Format code H
                                   )

        def __encodeData(self):
            # Store timestamp and embed in data for later validation
            data_time = struct.pack("d", time.time())
            self.setPingSendTime(struct.unpack("d", data_time)[0])

            dataRawEncoded = self.getDataRaw().encode("utf-8")

            self.__data = data_time + dataRawEncoded


        def __packAndRecalculateChecksum(self):
            # Checksum is calculated with the following sequence to confirm data in up to date
            self.__packHeader()                 # packHeader() and encodeData() transfer data to their respective bit
                                                # locations, otherwise, the bit sequences are empty or incorrect.
            self.__encodeData()
            self.__recalculateChecksum()        # Result will set new checksum value
            self.__packHeader()                 # Header is rebuilt to include new checksum value

        def __validateIcmpReplyPacketWithOriginalPingData(self, icmpReplyPacket):
            valid_response = True

            # Validate Sequence Number
            if icmpReplyPacket.getIcmpSequenceNumber() == self.getPacketSequenceNumber():
                icmpReplyPacket.setIcmpSequenceNumber_isValid(True)
            else:
                print(f"Sequence Number Mismatch!\tPacket: {self.getPacketSequenceNumber()}\t"
                      f"Reply: {icmpReplyPacket.getIcmpSequenceNumber()}") if self.__DEBUG_IcmpPacket else 0
                valid_response = False

            # Validate Identifier
            if icmpReplyPacket.getIcmpIdentifier() == self.getPacketIdentifier():
                icmpReplyPacket.setIcmpIdentifier_isValid(True)
            else:
                print(f"Identifier Mismatch!\tPacket: {self.getPacketIdentifier()}\t"
                      f"Reply: {icmpReplyPacket.getIcmpIdentifier()}") if self.__DEBUG_IcmpPacket else 0
                valid_response = False

            # Validate Data
            if icmpReplyPacket.getIcmpData() == self.getDataRaw():
                icmpReplyPacket.setIcmpData_isValid(True)
            else:
                print(f"Data Mismatch!\tPacket: {self.getDataRaw()}\t"
                      f"Reply: {icmpReplyPacket.getIcmpData()}") if self.__DEBUG_IcmpPacket else 0
                valid_response = False

            # Validate ICMP Type is Echo Reply
            if icmpReplyPacket.getIcmpType() == 0:
                icmpReplyPacket.setIcmpType_isValid(True)
            else:
                print(f"ICMP Type Issue!\t"
                      f"Reply Type: {icmpReplyPacket.getIcmpType()}\tExpected '0'") if self.__DEBUG_IcmpPacket else 0

            # Validate ICMP Code is Echo Reply
            if icmpReplyPacket.getIcmpCode() == self.getIcmpCode():
                icmpReplyPacket.setIcmpCode_isValid(False)
            else:
                print(f"ICMP Code Issue!\t"
                      f"Reply Code: {icmpReplyPacket.getIcmpCode()}\tExpected '0'") if self.__DEBUG_IcmpPacket else 0

# TODO: Debug Checksum Validation
            # Validate Header Checksum
            if icmpReplyPacket.getIcmpHeaderChecksum() == self.getPacketChecksum():
                icmpReplyPacket.setIcmpHeaderChecksum_isValid(True)
            else:
                print(f"Checksum Mismatch!\tPacket: {self.getPacketChecksum()}\t"
                      f"Reply: {icmpReplyPacket.getIcmpHeaderChecksum()}") if self.__DEBUG_IcmpPacket else 0

            # Validate Embedded Time Stamp
            if icmpReplyPacket.getDateTimeSent() == self.getPingSendTime():
                icmpReplyPacket.setDateTimeSent_isValid(True)
            else:
                print(f"Timestamp Mismatch!\tPacket: {self.getPingSendTime()}\t"
                      f"Reply: {icmpReplyPacket.getDateTimeSent()}") if self.__DEBUG_IcmpPacket else 0

            icmpReplyPacket.setIsValidResponse(valid_response)

        # ############################################################################################################ #
        # IcmpPacket Class Public Functions                                                                            #
        # ############################################################################################################ #
        def buildPacket_echoRequest(self, packetIdentifier, packetSequenceNumber):
            self.setIcmpType(8)
            self.setIcmpCode(0)
            self.setPacketIdentifier(packetIdentifier)
            self.setPacketSequenceNumber(packetSequenceNumber)
            self.__dataRaw = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
            self.__packAndRecalculateChecksum()

        def sendEchoRequest(self):
            if len(self.__icmpTarget.strip()) <= 0 | len(self.__destinationIpAddress.strip()) <= 0:
                self.setIcmpTarget("127.0.0.1")

            print("Pinging (" + self.__icmpTarget + ") " + self.__destinationIpAddress)

            mySocket = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)
            mySocket.settimeout(self.__ipTimeout)
            mySocket.bind(("", 0))
            mySocket.setsockopt(IPPROTO_IP, IP_TTL, struct.pack('I', self.getTtl()))  # Unsigned int - 4 bytes
            try:
                mySocket.sendto(b''.join([self.__header, self.__data]), (self.__destinationIpAddress, 0))
                timeLeft = 30
                startedSelect = time.time()
                whatReady = select.select([mySocket], [], [], timeLeft)
                endSelect = time.time()
                howLongInSelect = (endSelect - startedSelect)
                if whatReady[0] == []:  # Timeout
                    print("  *        *        *        *        *    Request timed out.")
                recvPacket, addr = mySocket.recvfrom(1024)  # recvPacket - bytes object representing data received
                # addr  - address of socket sending data
                timeReceived = time.time()
                timeLeft = timeLeft - howLongInSelect
                if timeLeft <= 0:
                    print("  *        *        *        *        *    Request timed out (By no remaining time left).")

                else:
                    # Fetch the ICMP type and code from the received packet
                    icmpType, icmpCode = recvPacket[20:22]

                    # Time Exceeded
                    if icmpType == 11:

                        icmpReplyPacket = IcmpHelperLibrary.IcmpPacket_EchoReply(recvPacket)
                        self.__validateIcmpReplyPacketWithOriginalPingData(icmpReplyPacket)
                        self.__receivedValidReply = icmpReplyPacket.isValidResponse()
                        self.setRTT((timeReceived - icmpReplyPacket.getDateTimeSent()) * 1000)
                        icmpReplyPacket.printResultToConsole(self.getTtl(), timeReceived, addr)

                    # Destination Unreachable
                    elif icmpType == 3:
                        print(f"Error from {addr[0]}: {self.ICMPCodes[icmpType][icmpCode]}")
                        self.__receivedValidReply = False

                    elif icmpType == 0:                         # Echo Reply
                        icmpReplyPacket = IcmpHelperLibrary.IcmpPacket_EchoReply(recvPacket)
                        self.__validateIcmpReplyPacketWithOriginalPingData(icmpReplyPacket)
                        self.__receivedValidReply = icmpReplyPacket.isValidResponse()
                        self.setRTT((timeReceived - icmpReplyPacket.getDateTimeSent())*1000)
                        icmpReplyPacket.printResultToConsole(self.getTtl(), timeReceived, addr)
                        return      # Echo reply is the end and therefore should return

                    else:
                        print("Error: Response out of scope")
            except timeout:
                print("  *        *        *        *        *    Request timed out (By Exception).")
            finally:
                mySocket.close()

        def printIcmpPacketHeader_hex(self):
            print("Header Size: ", len(self.__header))
            for i in range(len(self.__header)):
                print("i=", i, " --> ", self.__header[i:i+1].hex())

        def printIcmpPacketData_hex(self):
            print("Data Size: ", len(self.__data))
            for i in range(len(self.__data)):
                print("i=", i, " --> ", self.__data[i:i + 1].hex())

        def printIcmpPacket_hex(self):
            print("Printing packet in hex...")
            self.printIcmpPacketHeader_hex()
            self.printIcmpPacketData_hex()

    # ################################################################################################################ #
    # Class IcmpPacket_EchoReply                                                                                       #
    #                                                                                                                  #
    # References:                                                                                                      #
    # http://www.networksorcery.com/enp/protocol/icmp/msg0.htm                                                         #
    #                                                                                                                  #
    # ################################################################################################################ #
    class IcmpPacket_EchoReply:
        # ############################################################################################################ #
        # IcmpPacket_EchoReply Class Scope Variables                                                                   #
        # ############################################################################################################ #
        __recvPacket = b''
        
        # ############################################################################################################ #
        # IcmpPacket_EchoReply Constructors                                                                            #
        # ############################################################################################################ #
        def __init__(self, recvPacket):
            self.__recvPacket = recvPacket
            self.__isValidResponse = False                   # Will be explicitly set to T/F during Validation
            self.__IcmpIdentifier_isValid = False           # Assume all checks fail until explicitly tested
            self.__IcmpSequenceNumber_isValid = False
            self.__IcmpData_isValid = False
            self.__IcmpType_isValid = False
            self.__IcmpCode_isValid = False
            self.__IcmpHeaderChecksum_isValid = False
            self.__DateTimeSent_isValid = False

        # ############################################################################################################ #
        # IcmpPacket_EchoReply Getters                                                                                 #
        # ############################################################################################################ #
        def getIcmpType(self):
            # Method 1
            # bytes = struct.calcsize("B")        # Format code B is 1 byte
            # return struct.unpack("!B", self.__recvPacket[20:20 + bytes])[0]

            # Method 2
            return self.__unpackByFormatAndPosition("B", 20)

        def getIcmpCode(self):
            # Method 1
            # bytes = struct.calcsize("B")        # Format code B is 1 byte
            # return struct.unpack("!B", self.__recvPacket[21:21 + bytes])[0]

            # Method 2
            return self.__unpackByFormatAndPosition("B", 21)

        def getIcmpHeaderChecksum(self):
            # Method 1
            # For reasons I do not understand, I had to manually adjust this so that it did not include the "!" in the unpack
            bytes = struct.calcsize("H")        # Format code H is 2 bytes
            return struct.unpack("H", self.__recvPacket[22:22 + bytes])[0]

            # Method 2
            # return self.__unpackByFormatAndPosition("H", 22)

        def getIcmpIdentifier(self):
            # Method 1
            # bytes = struct.calcsize("H")        # Format code H is 2 bytes
            # return struct.unpack("!H", self.__recvPacket[24:24 + bytes])[0]

            # Method 2
            return self.__unpackByFormatAndPosition("H", 24)

        def getIcmpSequenceNumber(self):
            # Method 1
            # bytes = struct.calcsize("H")        # Format code H is 2 bytes
            # return struct.unpack("!H", self.__recvPacket[26:26 + bytes])[0]

            # Method 2
            return self.__unpackByFormatAndPosition("H", 26)

        def getDateTimeSent(self):
            # This accounts for bytes 28 through 35 = 64 bits
            # For reasons I do not understand, I had to manually adjust this so that it did not include the "!" in the unpack
            return struct.unpack("d", self.__recvPacket[28:28+struct.calcsize("d")])[0]
            return self.__unpackByFormatAndPosition("d", 28)   # Used to track overall round trip time
                                                               # time.time() creates a 64 bit value of 8 bytes

        def getIcmpData(self):
            # This accounts for bytes 36 to the end of the packet.
            return self.__recvPacket[36:].decode('utf-8')


        # ############################################################################################################ #
        # IcmpPacket_EchoReply Setters                                                                                 #
        # ############################################################################################################ #
        def setIsValidResponse(self, booleanValue):
            self.__isValidResponse = booleanValue

        def setIcmpIdentifier_isValid(self, booleanValue):
            self.__IcmpIdentifier_isValid = booleanValue

        def setIcmpSequenceNumber_isValid(self, booleanValue):
            self.__IcmpSequenceNumber_isValid = booleanValue

        def setIcmpData_isValid(self, booleanValue):
            self.__IcmpData_isValid = booleanValue

        def setIcmpType_isValid(self, booleanValue):
            self.__IcmpType_isValid = booleanValue

        def setIcmpCode_isValid(self, booleanValue):
            self.__IcmpCode_isValid = booleanValue

        def setIcmpHeaderChecksum_isValid(self, booleanValue):
            self.__IcmpHeaderChecksum_isValid = booleanValue
        
        def setDateTimeSent_isValid(self, booleanValue):
            self.__DateTimeSent_isValid = booleanValue

        # ############################################################################################################ #
        # IcmpPacket_EchoReply Private Functions                                                                       #
        # ############################################################################################################ #
        def __unpackByFormatAndPosition(self, formatCode, basePosition):
            numberOfbytes = struct.calcsize(formatCode)
            return struct.unpack("!" + formatCode, self.__recvPacket[basePosition:basePosition + numberOfbytes])[0]

        # ############################################################################################################ #
        # IcmpPacket_EchoReply Public Functions                                                                        #
        # ############################################################################################################ #
        def printResultToConsole(self, ttl, timeReceived, addr):
            bytes = struct.calcsize("d")
            timeSent = struct.unpack("d", self.__recvPacket[28:28 + bytes])[0]

            print(f"TTL={ttl}\t"
                  f"RTT={((timeReceived - timeSent) * 1000):.0f} ms\t"
                  f"Type={self.getIcmpType()}\t"
                  f"Code={self.getIcmpCode()}\t"
                  f"Identifier: {self.getIcmpIdentifier()}\t"
                  f"Sequence Number: {self.getIcmpSequenceNumber()}\t"
                  f"Replying Address: {addr[0]}"
                 )

        def isValidResponse(self):
            return self.__isValidResponse

# #################################################################################################################### #
# main()                                                                                                               #
# #################################################################################################################### #
def main():
    icmpHelperPing = IcmpHelperLibrary()


    # Choose one of the following by uncommenting out the line
    # icmpHelperPing.sendPing("127.0.0.1")
    icmpHelperPing.sendPing("8.8.8.8")
    # icmpHelperPing.sendPing("www.google.com")
    # icmpHelperPing.sendPing("164.151.129.20")
    # icmpHelperPing.sendPing("209.233.126.254")
    # icmpHelperPing.sendPing("www.google.com")
    # icmpHelperPing.sendPing("gaia.cs.umass.edu")
    # icmpHelperPing.sendPing("200.10.227.250")

    icmpHelperPing.traceRoute("8.8.8.8")
    # icmpHelperPing.traceRoute("164.151.129.20")
    # icmpHelperPing.traceRoute("122.56.99.243")


if __name__ == "__main__":
    main()
